package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// Groups, role assignments and custom attributes, managed through the admin API and the
// CLI. The exported methods are what both use; by ("admin", "cli") goes into the audit.

// ErrRefused is a change the directory refuses: Code says why (as the admin API reports
// it) and Error how to fix it.
type ErrRefused struct {
	Status int
	Code   string
	Msg    string
}

func (e *ErrRefused) Error() string { return e.Msg }

func refused(status int, code, msg string) error { return &ErrRefused{status, code, msg} }

// writeDirectoryError answers an admin API call that failed.
func writeDirectoryError(w http.ResponseWriter, err error) {
	var re *ErrRefused
	switch {
	case errors.As(err, &re):
		writeJSON(w, re.Status, apiErrorDesc{Error: re.Code, Description: re.Msg})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusConflict, apiError{Error: "conflict"})
	case errors.Is(err, store.ErrCycle):
		writeJSON(w, http.StatusConflict, apiErrorDesc{Error: "cycle", Description: err.Error()})
	case errors.Is(err, store.ErrTooDeep):
		writeJSON(w, http.StatusConflict, apiErrorDesc{Error: "too_deep", Description: err.Error()})
	case errors.Is(err, store.ErrHasChildren):
		writeJSON(w, http.StatusConflict, apiErrorDesc{Error: "has_children", Description: err.Error()})
	case errors.Is(err, store.ErrDomainTaken):
		writeJSON(w, http.StatusConflict, apiErrorDesc{Error: "domain_taken", Description: err.Error()})
	case errors.Is(err, store.ErrLastOwner):
		writeJSON(w, http.StatusConflict, apiErrorDesc{Error: "last_owner", Description: err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
	}
}

// apiErrorDesc is an error with a description, for the admin API.
type apiErrorDesc struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// auditCtx writes an audit event for a change made outside an HTTP request (or inside one:
// the context carries the address).
func (s *Server) auditCtx(ctx context.Context, e store.AuditEvent) {
	e.IP = ipFrom(ctx)
	if err := s.store.Audit(ctx, &e); err != nil {
		s.log.Error("audit write failed", "err", err)
	}
	s.audited(&e)
	s.log.Info("audit", "event", e.Event, "client", e.ClientID, "user", e.UserID, "ip", e.IP)
}

// ---- groups ----------------------------------------------------------------------------

// GroupInfo is a group as the admin API and CLI show it.
type GroupInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parent      string `json:"parent,omitempty"`
	Path        string `json:"path"`
	// Source is "config" (members by rule, changed in the config only) or "database".
	Source string `json:"source"`
}

// Groups lists the realm's groups, configured and kept in the database, by path.
func (s *Server) Groups(ctx context.Context) ([]GroupInfo, error) {
	tree, dbGroups, err := s.groupTree(ctx)
	if err != nil {
		return nil, err
	}
	out := []GroupInfo{}
	for _, g := range s.cfg().Groups {
		out = append(out, GroupInfo{Name: g.Name, Description: g.Description, Parent: g.Parent, Path: groupPath(tree, g.Name), Source: "config"})
	}
	for _, g := range dbGroups {
		if n := tree[g.Name]; n != nil && !n.configured {
			out = append(out, GroupInfo{Name: g.Name, Description: g.Description, Parent: n.parent, Path: groupPath(tree, g.Name), Source: "database"})
		}
	}
	slices.SortFunc(out, func(a, b GroupInfo) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

func (s *Server) notConfigured(name string) error {
	if s.cfg().ConfigGroup(name) != nil {
		return refused(http.StatusConflict, "configured_group", "group "+name+" is defined in the config: change it there")
	}
	return nil
}

// CreateGroup adds a group to the database, under parent (a database group) unless it is "".
func (s *Server) CreateGroup(ctx context.Context, name, description, parent, by string) (*store.Group, error) {
	if !config.GroupNameRe.MatchString(name) {
		return nil, refused(http.StatusBadRequest, "invalid_name", "a group name is letters, digits and _ . - (up to 64)")
	}
	if len(description) > 512 {
		return nil, refused(http.StatusBadRequest, "invalid_request", "the description is longer than 512 characters")
	}
	if err := s.notConfigured(name); err != nil {
		return nil, err
	}
	if parent != "" && s.cfg().ConfigGroup(parent) != nil {
		return nil, refused(http.StatusBadRequest, "configured_parent", "a database group can't be nested under a configured group")
	}
	g, err := s.store.CreateGroup(ctx, name, description, parent, config.MaxGroupDepth)
	if err != nil {
		return nil, err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "group_created", Detail: map[string]any{"by": by, "group": name, "parent": parent}})
	return g, nil
}

// UpdateGroup changes a database group's description or parent.
func (s *Server) UpdateGroup(ctx context.Context, name string, c store.GroupChange, by string) (*store.Group, error) {
	if err := s.notConfigured(name); err != nil {
		return nil, err
	}
	if c.Description != nil && len(*c.Description) > 512 {
		return nil, refused(http.StatusBadRequest, "invalid_request", "the description is longer than 512 characters")
	}
	if c.Parent != nil && *c.Parent != "" && s.cfg().ConfigGroup(*c.Parent) != nil {
		return nil, refused(http.StatusBadRequest, "configured_parent", "a database group can't be nested under a configured group")
	}
	g, err := s.store.UpdateGroup(ctx, name, c, config.MaxGroupDepth)
	if err != nil {
		return nil, err
	}
	detail := map[string]any{"by": by, "group": name}
	if c.Parent != nil {
		detail["parent"] = *c.Parent
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "group_updated", Detail: detail})
	return g, nil
}

// DeleteGroup removes a database group (with no groups under it).
func (s *Server) DeleteGroup(ctx context.Context, name, by string) error {
	if err := s.notConfigured(name); err != nil {
		return err
	}
	if err := s.store.DeleteGroup(ctx, name); err != nil {
		return err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "group_deleted", Detail: map[string]any{"by": by, "group": name}})
	return nil
}

// AddGroupMember adds a user to a database group.
func (s *Server) AddGroupMember(ctx context.Context, name, userID, by string) error {
	if err := s.notConfigured(name); err != nil {
		return err
	}
	if err := s.store.AddGroupMember(ctx, name, userID); err != nil {
		return err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "group_member_added", UserID: userID, Detail: map[string]any{"by": by, "group": name}})
	return nil
}

// RemoveGroupMember takes a user out of a database group.
func (s *Server) RemoveGroupMember(ctx context.Context, name, userID, by string) error {
	if err := s.notConfigured(name); err != nil {
		return err
	}
	removed, err := s.store.RemoveGroupMember(ctx, name, userID)
	if err != nil {
		return err
	}
	if !removed {
		return store.ErrNotFound
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "group_member_removed", UserID: userID, Detail: map[string]any{"by": by, "group": name}})
	return nil
}

// GroupMembers lists a database group's direct members.
func (s *Server) GroupMembers(ctx context.Context, name string) ([]*store.User, error) {
	if s.cfg().ConfigGroup(name) != nil {
		return nil, refused(http.StatusConflict, "configured_group", "group "+name+"'s members are the users its rule in the config matches")
	}
	return s.store.GroupMembers(ctx, name)
}

// UserAuthz is what the admin API and CLI show of a user's groups and roles.
type UserAuthz struct {
	// Groups are the groups the user is in (inherited ones too); Paths the direct ones.
	Groups []string `json:"groups"`
	Paths  []string `json:"paths"`
	// Roles are the realm roles the user has, by any means; Assigned the assignments.
	Roles    []string                `json:"roles"`
	Assigned []*store.RoleAssignment `json:"assigned"`
	Clients  []AudienceRoles         `json:"clients"`
	Orgs     []OrgMembershipView     `json:"organizations,omitempty"`
}

// AudienceRoles are the roles a user has of one client or resource.
type AudienceRoles struct {
	ClientID string   `json:"client_id,omitempty"`
	Resource string   `json:"resource,omitempty"`
	Roles    []string `json:"roles"`
}

// UserAuthz describes a user's groups and roles.
func (s *Server) UserAuthz(ctx context.Context, userID string) (*UserAuthz, error) {
	u, err := s.store.User(ctx, userID)
	if err != nil {
		return nil, err
	}
	p := s.principalOf(ctx, u)
	out := &UserAuthz{Groups: nonNil(p.sub.Groups), Paths: nonNil(p.paths), Roles: s.realmRoles(p), Assigned: p.assigned, Clients: []AudienceRoles{}}
	if out.Assigned == nil {
		out.Assigned = []*store.RoleAssignment{}
	}
	for _, c := range s.cfg().Clients {
		if roles := c.Roles.Granted(&p.sub, p.assignedTo(clientTarget(c.ID))); len(roles) > 0 {
			out.Clients = append(out.Clients, AudienceRoles{ClientID: c.ID, Roles: roles})
		}
	}
	for _, r := range s.cfg().Resources {
		if roles := r.Roles.Granted(&p.sub, p.assignedTo(resourceTarget(r.URL))); len(roles) > 0 {
			out.Clients = append(out.Clients, AudienceRoles{Resource: r.URL, Roles: roles})
		}
	}
	if s.cfg().Organizations.Enabled {
		orgs, err := s.store.UserOrgs(ctx, userID)
		if err != nil {
			return nil, err
		}
		for _, o := range orgs {
			out.Orgs = append(out.Orgs, orgMembershipView(o))
		}
	}
	return out, nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// roleTarget checks a role named for an assignment: a realm role, or one of the client's
// or the resource's. It returns the assignment's target.
func (s *Server) roleTarget(role, clientID, resource string) (string, error) {
	switch {
	case clientID != "" && resource != "":
		return "", refused(http.StatusBadRequest, "invalid_request", "name a client or a resource, not both")
	case clientID != "":
		c := s.cfg().Client(clientID)
		if c == nil {
			return "", refused(http.StatusBadRequest, "unknown_client", "client "+clientID+" is not configured")
		}
		if !c.Roles.Has(role) {
			return "", refused(http.StatusBadRequest, "unknown_role", "client "+clientID+" has no role "+role)
		}
		return clientTarget(c.ID), nil
	case resource != "":
		r := s.cfg().Resource(resource)
		if r == nil {
			return "", refused(http.StatusBadRequest, "unknown_resource", "resource "+resource+" is not configured")
		}
		if !r.Roles.Has(role) {
			return "", refused(http.StatusBadRequest, "unknown_role", "resource "+r.URL+" has no role "+role)
		}
		return resourceTarget(r.URL), nil
	}
	if !s.cfg().Roles.Has(role) {
		return "", refused(http.StatusBadRequest, "unknown_role", "no realm role "+role+" is configured")
	}
	return "", nil
}

// AssignRole gives a user a role directly: a realm role, or a client's or a resource's.
func (s *Server) AssignRole(ctx context.Context, userID, role, clientID, resource, by string) error {
	target, err := s.roleTarget(role, clientID, resource)
	if err != nil {
		return err
	}
	if err := s.store.AssignRole(ctx, userID, target, role); err != nil {
		return err
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "role_assigned", UserID: userID, Detail: map[string]any{"by": by, "role": role, "target": target}})
	return nil
}

// UnassignRole takes a role assignment away. The role need not be configured any more.
func (s *Server) UnassignRole(ctx context.Context, userID, role, clientID, resource, by string) error {
	target := ""
	switch {
	case clientID != "" && resource != "":
		return refused(http.StatusBadRequest, "invalid_request", "name a client or a resource, not both")
	case clientID != "":
		target = clientTarget(clientID)
	case resource != "":
		if r := s.cfg().Resource(resource); r != nil {
			resource = r.URL
		}
		target = resourceTarget(resource)
	}
	removed, err := s.store.UnassignRole(ctx, userID, target, role)
	if err != nil {
		return err
	}
	if !removed {
		return store.ErrNotFound
	}
	s.auditCtx(ctx, store.AuditEvent{Event: "role_unassigned", UserID: userID, Detail: map[string]any{"by": by, "role": role, "target": target}})
	return nil
}

// ---- custom attributes -----------------------------------------------------------------

// Attributes are a user's attribute values by attribute name: the names are configured,
// so it is a map. Each value is JSON of the attribute's type.
type Attributes map[string]json.RawMessage

// UserAttributes returns a user's attribute values (only attributes still configured).
func (s *Server) UserAttributes(ctx context.Context, userID string) (Attributes, error) {
	if _, err := s.store.User(ctx, userID); err != nil {
		return nil, err
	}
	list, err := s.store.UserAttributes(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := Attributes{}
	for _, a := range list {
		if s.cfg().Attribute(a.Name) != nil {
			out[a.Name] = a.Value
		}
	}
	return out, nil
}

// SetUserAttributes changes a user's attribute values: each named attribute is set, or
// removed with null (or an empty string or list). With userOnly, only attributes users may
// edit can be changed (for the account page and sign-up).
func (s *Server) SetUserAttributes(ctx context.Context, userID string, values Attributes, userOnly bool, by string) error {
	set, remove, err := s.checkAttributes(values, userOnly)
	if err != nil {
		return err
	}
	if len(set) == 0 && len(remove) == 0 {
		return nil
	}
	if err := s.store.SetUserAttributes(ctx, userID, set, remove); err != nil {
		return err
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	slices.Sort(names)
	s.auditCtx(ctx, store.AuditEvent{Event: "attributes_changed", UserID: userID, Detail: map[string]any{"by": by, "attributes": names}})
	return nil
}

// checkAttributes checks attribute values against the schema.
func (s *Server) checkAttributes(values Attributes, userOnly bool) (set []*store.UserAttribute, remove []string, err error) {
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		a := s.cfg().Attribute(name)
		if a == nil || (userOnly && !a.UserEditable) {
			return nil, nil, refused(http.StatusBadRequest, "unknown_attribute", "no attribute "+name+" can be set")
		}
		v, empty, err := a.ParseValue(values[name])
		if err != nil {
			return nil, nil, refused(http.StatusBadRequest, "invalid_attribute", err.Error())
		}
		if empty {
			remove = append(remove, name)
		} else {
			set = append(set, &store.UserAttribute{Name: name, Value: v})
		}
	}
	return set, remove, nil
}

// ---- the admin API -----------------------------------------------------------------------

func (s *Server) adminGroups(w http.ResponseWriter, r *http.Request) {
	list, err := s.Groups(r.Context())
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Groups []GroupInfo `json:"groups"`
	}{list})
}

// adminGroupBody creates or changes a group. For a change, only the members present count;
// "parent": "" moves the group to the top.
type adminGroupBody struct {
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Parent      *string `json:"parent"`
}

func (s *Server) adminCreateGroup(w http.ResponseWriter, r *http.Request) {
	var body adminGroupBody
	if !decodeBody(w, r, &body) {
		return
	}
	g, err := s.CreateGroup(r.Context(), body.Name, deref(body.Description), deref(body.Parent), adminBy(r))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.groupInfo(r.Context(), g.Name))
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// groupInfo describes one group, by name.
func (s *Server) groupInfo(ctx context.Context, name string) *GroupInfo {
	list, _ := s.Groups(ctx)
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

// adminGroup is a group with its direct members (for a database group).
type adminGroup struct {
	GroupInfo
	Members []apiUser `json:"members,omitempty"`
}

func (s *Server) adminGetGroup(w http.ResponseWriter, r *http.Request) {
	g := s.groupInfo(r.Context(), r.PathValue("name"))
	if g == nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	out := adminGroup{GroupInfo: *g}
	if g.Source == "database" {
		users, err := s.GroupMembers(r.Context(), g.Name)
		if err != nil {
			writeDirectoryError(w, err)
			return
		}
		out.Members = []apiUser{}
		for _, u := range users {
			out.Members = append(out.Members, toAPIUser(u))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) adminUpdateGroup(w http.ResponseWriter, r *http.Request) {
	var body adminGroupBody
	if !decodeBody(w, r, &body) {
		return
	}
	g, err := s.UpdateGroup(r.Context(), r.PathValue("name"), store.GroupChange{Description: body.Description, Parent: body.Parent}, adminBy(r))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.groupInfo(r.Context(), g.Name))
}

func (s *Server) adminDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteGroup(r.Context(), r.PathValue("name"), adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// adminUserRef names a user in a request body.
type adminUserRef struct {
	UserID string `json:"user_id"`
}

func (s *Server) adminAddGroupMember(w http.ResponseWriter, r *http.Request) {
	var body adminUserRef
	if !decodeBody(w, r, &body) {
		return
	}
	if err := s.AddGroupMember(r.Context(), r.PathValue("name"), body.UserID, adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	if err := s.RemoveGroupMember(r.Context(), r.PathValue("name"), r.PathValue("user"), adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminUserAuthz(w http.ResponseWriter, r *http.Request) {
	out, err := s.UserAuthz(r.Context(), r.PathValue("id"))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// adminRoleBody names a role to assign: a realm role, or a client's or a resource's.
type adminRoleBody struct {
	Role     string `json:"role"`
	ClientID string `json:"client_id"`
	Resource string `json:"resource"`
}

func (s *Server) adminAssignRole(w http.ResponseWriter, r *http.Request) {
	var body adminRoleBody
	if !decodeBody(w, r, &body) {
		return
	}
	if err := s.AssignRole(r.Context(), r.PathValue("id"), body.Role, body.ClientID, body.Resource, adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminUnassignRole(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if err := s.UnassignRole(r.Context(), r.PathValue("id"), r.PathValue("role"), q.Get("client_id"), q.Get("resource"), adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// adminAttributes is a user's attribute values.
type adminAttributes struct {
	Attributes Attributes `json:"attributes"`
}

func (s *Server) adminUserAttributes(w http.ResponseWriter, r *http.Request) {
	attrs, err := s.UserAttributes(r.Context(), r.PathValue("id"))
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, adminAttributes{attrs})
}

func (s *Server) adminSetAttributes(w http.ResponseWriter, r *http.Request) {
	var body adminAttributes
	if !decodeBody(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if err := s.SetUserAttributes(r.Context(), id, body.Attributes, false, adminBy(r)); err != nil {
		writeDirectoryError(w, err)
		return
	}
	attrs, err := s.UserAttributes(r.Context(), id)
	if err != nil {
		writeDirectoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, adminAttributes{attrs})
}

// ---- attributes on the account page and the sign-up form ---------------------------------

// apiAttribute is a user-editable attribute as the UI shows it: what the field is, and on
// the account page its value.
type apiAttribute struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	// Required at sign-up.
	Required  bool            `json:"required,omitempty"`
	Pattern   string          `json:"pattern,omitempty"`
	MaxLength int             `json:"max_length"`
	MaxItems  int             `json:"max_items,omitempty"`
	Value     json.RawMessage `json:"value,omitempty"`
}

// editableAttributes are the attributes users edit; with values (the account page), each
// with the user's value.
func (s *Server) editableAttributes(values Attributes) []apiAttribute {
	out := []apiAttribute{}
	for _, a := range s.cfg().Attributes {
		if !a.UserEditable {
			continue
		}
		f := apiAttribute{Name: a.Name, Type: a.Type, Label: a.Label, Description: a.Description, Required: a.RequiredAtSignup,
			Pattern: a.Pattern, MaxLength: a.MaxLength}
		if a.Type == config.AttrStringList {
			f.MaxItems = a.MaxItems
		}
		if values != nil {
			f.Value = values[a.Name]
		}
		out = append(out, f)
	}
	return out
}

// apiUpdateAttributes changes the signed-in user's editable attributes.
func (s *Server) apiUpdateAttributes(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, false)
	if !ok {
		return
	}
	var body adminAttributes
	if !decodeBody(w, r, &body) {
		return
	}
	if err := s.SetUserAttributes(r.Context(), user.ID, body.Attributes, true, "user"); err != nil {
		writeDirectoryError(w, err)
		return
	}
	s.store.DropRequiredActions(r.Context(), user.ID, config.ActionUpdateProfile)
	w.WriteHeader(http.StatusNoContent)
}

// signupAttributes checks the attributes of a sign-up: only editable ones, and every one
// required at sign-up present.
func (s *Server) signupAttributes(values Attributes) ([]*store.UserAttribute, error) {
	set, _, err := s.checkAttributes(values, true)
	if err != nil {
		return nil, err
	}
	for _, a := range s.cfg().Attributes {
		if a.RequiredAtSignup && !slices.ContainsFunc(set, func(x *store.UserAttribute) bool { return x.Name == a.Name }) {
			return nil, refused(http.StatusBadRequest, "attribute_required", "attribute "+a.Name+" is required")
		}
	}
	return set, nil
}

// AttributeArg turns a command-line value into an attribute value: JSON as it is, or for a
// string_list comma-separated items, or else a string.
func (s *Server) AttributeArg(name, arg string) (json.RawMessage, error) {
	a := s.cfg().Attribute(name)
	if a == nil {
		return nil, refused(http.StatusBadRequest, "unknown_attribute", "no attribute "+name+" is configured")
	}
	if json.Valid([]byte(arg)) && (a.Type != config.AttrString || strings.HasPrefix(strings.TrimSpace(arg), `"`)) {
		return json.RawMessage(arg), nil
	}
	if a.Type == config.AttrStringList {
		b, _ := json.Marshal(strings.Split(arg, ","))
		return b, nil
	}
	b, _ := json.Marshal(arg)
	return b, nil
}
