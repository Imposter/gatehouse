package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/scimfilter"
	"github.com/Imposter/gatehouse/internal/store"
)

// SCIM 2.0 (RFC 7643, 7644) at <issuer>/scim/v2: an identity provider (Entra ID, Okta, ...)
// creates, updates, disables and deletes users and groups. It sees and changes only what it
// provisioned: other accounts aren't listed, and a new user whose email another account owns
// is refused rather than adopted. Every change is audited (and so goes to webhooks).

const (
	scimUserSchema   = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema  = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema  = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimErrorSchema  = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimSPCSchema    = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	scimRTSchema     = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	scimSchemaSchema = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	scimMediaType    = "application/scim+json"
	scimMaxBody      = 1 << 20
)

// ---- resources -----------------------------------------------------------------------------

// scimBool is a boolean that also reads "True" and "false" strings (Entra ID sends both).
type scimBool bool

func (b *scimBool) UnmarshalJSON(raw []byte) error {
	var v bool
	if err := json.Unmarshal(raw, &v); err == nil {
		*b = scimBool(v)
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	switch strings.ToLower(s) {
	case "true":
		*b = true
	case "false":
		*b = false
	default:
		return errors.New("not a boolean")
	}
	return nil
}

type scimName struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type scimEmail struct {
	Value   string   `json:"value"`
	Type    string   `json:"type,omitempty"`
	Primary scimBool `json:"primary,omitempty"`
}

// scimRef is a reference to another resource: a group's member, a user's group.
type scimRef struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Ref     string `json:"$ref,omitempty"`
	Type    string `json:"type,omitempty"`
}

type scimMeta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created"`
	LastModified string `json:"lastModified"`
	Location     string `json:"location"`
}

// scimManager is the enterprise extension's manager. Entra ID sends a bare ID string.
type scimManager struct {
	Value       string `json:"value,omitempty"`
	Ref         string `json:"$ref,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
}

func (m *scimManager) UnmarshalJSON(raw []byte) error {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		*m = scimManager{Value: s}
		return nil
	}
	type plain scimManager
	return json.Unmarshal(raw, (*plain)(m))
}

type scimEnterpriseUser struct {
	EmployeeNumber string       `json:"employeeNumber,omitempty"`
	CostCenter     string       `json:"costCenter,omitempty"`
	Organization   string       `json:"organization,omitempty"`
	Division       string       `json:"division,omitempty"`
	Department     string       `json:"department,omitempty"`
	Manager        *scimManager `json:"manager,omitempty"`
}

// scimUser is a User resource (RFC 7643 §4.1), with the enterprise extension.
type scimUser struct {
	Schemas           []string            `json:"schemas"`
	ID                string              `json:"id,omitempty"`
	ExternalID        string              `json:"externalId,omitempty"`
	UserName          string              `json:"userName"`
	Name              *scimName           `json:"name,omitempty"`
	DisplayName       string              `json:"displayName,omitempty"`
	NickName          string              `json:"nickName,omitempty"`
	ProfileURL        string              `json:"profileUrl,omitempty"`
	Title             string              `json:"title,omitempty"`
	UserType          string              `json:"userType,omitempty"`
	PreferredLanguage string              `json:"preferredLanguage,omitempty"`
	Locale            string              `json:"locale,omitempty"`
	Timezone          string              `json:"timezone,omitempty"`
	Active            *scimBool           `json:"active,omitempty"`
	Emails            []scimEmail         `json:"emails,omitempty"`
	Groups            []scimRef           `json:"groups,omitempty"`
	Enterprise        *scimEnterpriseUser `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,omitempty"`
	Meta              *scimMeta           `json:"meta,omitempty"`
}

// scimGroup is a Group resource (RFC 7643 §4.2).
type scimGroup struct {
	Schemas     []string  `json:"schemas"`
	ID          string    `json:"id,omitempty"`
	ExternalID  string    `json:"externalId,omitempty"`
	DisplayName string    `json:"displayName"`
	Members     []scimRef `json:"members,omitempty"`
	Meta        *scimMeta `json:"meta,omitempty"`
}

type scimList[T any] struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []T      `json:"Resources"`
}

type scimErrorBody struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	SCIMType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// scimPatch is a PATCH request (RFC 7644 §3.5.2).
type scimPatch struct {
	Schemas    []string      `json:"schemas"`
	Operations []scimPatchOp `json:"Operations"`
}

type scimPatchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// scimErr is a request SCIM refuses, as its error response says it (RFC 7644 §3.12).
type scimErr struct {
	status   int
	scimType string
	detail   string
}

func (e *scimErr) Error() string { return e.detail }

func badSCIM(scimType, detail string) error {
	return &scimErr{http.StatusBadRequest, scimType, detail}
}

func writeSCIM(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", scimMediaType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	writeSCIM(w, status, scimErrorBody{Schemas: []string{scimErrorSchema}, Status: strconv.Itoa(status), SCIMType: scimType, Detail: detail})
}

// scimFail answers a failed request: a scimErr as itself, the store's errors as theirs.
func (s *Server) scimFail(w http.ResponseWriter, err error) {
	var se *scimErr
	var re *ErrRefused
	switch {
	case errors.As(err, &se):
		writeSCIMError(w, se.status, se.scimType, se.detail)
	case errors.As(err, &re):
		writeSCIMError(w, re.Status, "invalidValue", re.Msg)
	case errors.Is(err, store.ErrNotFound):
		writeSCIMError(w, http.StatusNotFound, "", "no such resource")
	case errors.Is(err, store.ErrUserNameTaken):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "userName is already in use")
	case errors.Is(err, store.ErrEmailTaken):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "the email address belongs to another account")
	case errors.Is(err, store.ErrSubjectTaken):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "another account signs in with this externalId")
	case errors.Is(err, store.ErrConflict):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "displayName is already in use")
	case errors.Is(err, store.ErrHasChildren):
		writeSCIMError(w, http.StatusConflict, "", "groups are nested under this group")
	default:
		s.log.Error("scim request failed", "err", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "server error")
	}
}

// ---- routing and authentication ------------------------------------------------------------

type scimClientKey struct{}

// scimRoutes registers the SCIM endpoints.
func (s *Server) scimRoutes(handle func(string, http.Handler), p string) {
	h := func(pattern string, resource string, fn http.HandlerFunc) {
		handle(pattern, s.limit("scim", s.scimAuth(resource, fn)))
	}
	base := p + "/scim/v2"
	h("GET "+base+"/ServiceProviderConfig", "other", s.scimServiceProviderConfig)
	h("GET "+base+"/ResourceTypes", "other", s.scimResourceTypes)
	h("GET "+base+"/ResourceTypes/{id}", "other", s.scimResourceType)
	h("GET "+base+"/Schemas", "other", s.scimSchemas)
	h("GET "+base+"/Schemas/{id}", "other", s.scimSchema)
	h("GET "+base+"/Users", "Users", s.scimListUsers)
	h("POST "+base+"/Users", "Users", s.scimCreateUser)
	h("GET "+base+"/Users/{id}", "Users", s.scimGetUser)
	h("PUT "+base+"/Users/{id}", "Users", s.scimReplaceUser)
	h("PATCH "+base+"/Users/{id}", "Users", s.scimPatchUser)
	h("DELETE "+base+"/Users/{id}", "Users", s.scimDeleteUser)
	h("GET "+base+"/Groups", "Groups", s.scimListGroups)
	h("POST "+base+"/Groups", "Groups", s.scimCreateGroup)
	h("GET "+base+"/Groups/{id}", "Groups", s.scimGetGroup)
	h("PUT "+base+"/Groups/{id}", "Groups", s.scimReplaceGroup)
	h("PATCH "+base+"/Groups/{id}", "Groups", s.scimPatchGroup)
	h("DELETE "+base+"/Groups/{id}", "Groups", s.scimDeleteGroup)
	h(base+"/{rest...}", "other", func(w http.ResponseWriter, r *http.Request) {
		writeSCIMError(w, http.StatusNotFound, "", "no such endpoint")
	})
}

// scimAuth checks the bearer token of a SCIM client, and counts the request.
func (s *Server) scimAuth(resource string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg().SCIMEnabled() {
			// Registered always (scim clients can come with a reload); answered only when configured.
			writeSCIMError(w, http.StatusNotFound, "", "SCIM is not configured")
			return
		}
		rec := &statusRecorder{ResponseWriter: w}
		label := "none"
		defer func() { s.metrics.SCIM(s.Realm(), label, resource, r.Method, cmp.Or(rec.status, http.StatusOK)) }()
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var cl *config.SCIMClient
		if ok && token != "" {
			cl = s.cfg().SCIMClientFor(token)
		}
		if cl == nil {
			// Audited at most once a minute per network, so a flood of bad tokens can't fill the log.
			ip := ipFrom(r.Context())
			if s.allowNotice(r.Context(), "scim_auth:"+clientnet.Source(ip), time.Minute) {
				s.audit(r, store.AuditEvent{Event: "scim_auth_failed"})
			}
			rec.Header().Set("WWW-Authenticate", `Bearer realm="gatehouse-scim"`)
			writeSCIMError(rec, http.StatusUnauthorized, "", "a valid bearer token is required")
			return
		}
		label = cl.ID
		h(rec, r.WithContext(context.WithValue(r.Context(), scimClientKey{}, cl)))
	}
}

func scimClientOf(r *http.Request) *config.SCIMClient {
	c, _ := r.Context().Value(scimClientKey{}).(*config.SCIMClient)
	return c
}

// scimDecode reads a JSON request body into v.
func scimDecode(w http.ResponseWriter, r *http.Request, v any) error {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct != "" && ct != scimMediaType && ct != "application/json" {
		return &scimErr{http.StatusUnsupportedMediaType, "", "send application/scim+json"}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scimMaxBody))
	if err != nil {
		return &scimErr{http.StatusRequestEntityTooLarge, "", "the request is too large"}
	}
	if err := json.Unmarshal(body, v); err != nil {
		return badSCIM("invalidSyntax", "the body is not a valid resource: "+err.Error())
	}
	return nil
}

func (s *Server) scimLocation(kind, id string) string {
	return s.cfg().URL("/scim/v2/" + kind + "/" + id)
}

func scimTime(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }

// ---- users ---------------------------------------------------------------------------------

// scimMapped is where a mapped SCIM attribute (scim.attributes) lives in a resource.
func scimMapped(u *scimUser, path string, create bool) *string {
	ent := func() *scimEnterpriseUser {
		if u.Enterprise == nil && create {
			u.Enterprise = &scimEnterpriseUser{}
		}
		return u.Enterprise
	}
	switch path {
	case "title":
		return &u.Title
	case "userType":
		return &u.UserType
	case "preferredLanguage":
		return &u.PreferredLanguage
	case "locale":
		return &u.Locale
	case "timezone":
		return &u.Timezone
	case "nickName":
		return &u.NickName
	case "profileUrl":
		return &u.ProfileURL
	}
	e := ent()
	if e == nil {
		return nil
	}
	switch strings.TrimPrefix(path, config.SCIMEnterprise+":") {
	case "employeeNumber":
		return &e.EmployeeNumber
	case "costCenter":
		return &e.CostCenter
	case "organization":
		return &e.Organization
	case "division":
		return &e.Division
	case "department":
		return &e.Department
	case "manager":
		if e.Manager == nil {
			if !create {
				return nil
			}
			e.Manager = &scimManager{}
		}
		return &e.Manager.Value
	}
	return nil
}

// scimUserOf renders a provisioned user.
func (s *Server) scimUserOf(ctx context.Context, pu *store.ProvisionedUser) (*scimUser, error) {
	u, su := pu.User, pu.SCIM
	active := scimBool(!u.Disabled)
	out := &scimUser{
		Schemas: []string{scimUserSchema}, ID: u.ID, ExternalID: su.ExternalID, UserName: su.UserName, DisplayName: u.Name,
		Active: &active,
		Meta:   &scimMeta{ResourceType: "User", Created: scimTime(su.CreatedAt), LastModified: scimTime(su.UpdatedAt), Location: s.scimLocation("Users", u.ID)},
	}
	if su.GivenName != "" || su.FamilyName != "" || u.Name != "" {
		out.Name = &scimName{Formatted: u.Name, GivenName: su.GivenName, FamilyName: su.FamilyName}
	}
	if u.Email != "" {
		out.Emails = []scimEmail{{Value: u.Email, Type: "work", Primary: true}}
	}
	if len(s.cfg().SCIM.Attributes) > 0 {
		attrs, err := s.UserAttributes(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		for name, path := range s.cfg().SCIM.Attributes {
			var v string
			if raw, ok := attrs[name]; ok && json.Unmarshal(raw, &v) == nil && v != "" {
				*scimMapped(out, path, true) = v
			}
		}
	}
	if out.Enterprise != nil {
		out.Schemas = append(out.Schemas, config.SCIMEnterprise)
	}
	groups, err := s.store.ProvisionedGroupIDs(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		out.Groups = append(out.Groups, scimRef{Value: g.GroupID, Display: g.DisplayName, Ref: s.scimLocation("Groups", g.GroupID), Type: "direct"})
	}
	return out, nil
}

// scimFields is what a User resource sets in Gatehouse.
type scimFields struct {
	change store.ProvisionedChange
	active bool
	attrs  Attributes
}

func (s *Server) scimFieldsOf(u *scimUser) (*scimFields, error) {
	userName := strings.TrimSpace(u.UserName)
	if userName == "" || len(userName) > 256 {
		return nil, badSCIM("invalidValue", "userName is required (at most 256 characters)")
	}
	if len(u.ExternalID) > 256 || len(u.DisplayName) > 256 {
		return nil, badSCIM("invalidValue", "externalId and displayName are at most 256 characters")
	}
	f := &scimFields{active: u.Active == nil || bool(*u.Active)}
	c := &f.change
	c.UserName, c.ExternalID, c.EmailVerified = userName, strings.TrimSpace(u.ExternalID), s.cfg().SCIM.TrustEmail
	if u.Name != nil {
		c.GivenName, c.FamilyName = strings.TrimSpace(u.Name.GivenName), strings.TrimSpace(u.Name.FamilyName)
	}
	// The email: the primary address, else a work one, else the first; else the userName
	// when it is an address (Entra's userPrincipalName, Okta's login).
	pick := -1
	for i, e := range u.Emails {
		switch {
		case bool(e.Primary):
			pick = i
		case pick < 0 && strings.EqualFold(e.Type, "work"):
			pick = i
		}
		if bool(e.Primary) {
			break
		}
	}
	if pick < 0 && len(u.Emails) > 0 {
		pick = 0
	}
	if pick >= 0 {
		c.Email = strings.ToLower(strings.TrimSpace(u.Emails[pick].Value))
	} else if e := strings.ToLower(userName); mail.ValidAddress(e) {
		c.Email = e
	}
	if c.Email != "" && !mail.ValidAddress(c.Email) {
		return nil, badSCIM("invalidValue", "emails: not an email address")
	}
	c.Name = strings.TrimSpace(u.DisplayName)
	if c.Name == "" && u.Name != nil {
		c.Name = strings.TrimSpace(u.Name.Formatted)
		if c.Name == "" {
			c.Name = strings.TrimSpace(c.GivenName + " " + c.FamilyName)
		}
	}
	if len(c.Name) > 128 {
		c.Name = c.Name[:128]
	}
	if len(s.cfg().SCIM.Attributes) > 0 {
		f.attrs = Attributes{}
		for name, path := range s.cfg().SCIM.Attributes {
			v := ""
			if p := scimMapped(u, path, false); p != nil {
				v = strings.TrimSpace(*p)
			}
			if v == "" {
				f.attrs[name] = json.RawMessage("null")
				continue
			}
			raw, _ := json.Marshal(v)
			f.attrs[name] = raw
		}
		if _, _, err := s.checkAttributes(f.attrs, false); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func (s *Server) scimListUsers(w http.ResponseWriter, r *http.Request) {
	filter, start, count, err := scimListParams(r, s.cfg().SCIM.MaxResults)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	all, err := s.store.ProvisionedUsers(r.Context())
	if err != nil {
		s.scimFail(w, err)
		return
	}
	var matched []*scimUser
	for _, pu := range all {
		u, err := s.scimUserOf(r.Context(), pu)
		if err != nil {
			s.scimFail(w, err)
			return
		}
		if filter == nil || filter.Match(userAttrs{u}) {
			matched = append(matched, u)
		}
	}
	writeSCIM(w, http.StatusOK, page(matched, start, count))
}

// page is one page of a list (startIndex is 1-based).
func page[T any](all []T, start, count int) scimList[T] {
	out := scimList[T]{Schemas: []string{scimListSchema}, TotalResults: len(all), StartIndex: start, Resources: []T{}}
	if from := start - 1; from < len(all) {
		out.Resources = all[from:min(len(all), from+count)]
	}
	out.ItemsPerPage = len(out.Resources)
	return out
}

func scimListParams(r *http.Request, maxResults int) (*scimfilter.Filter, int, int, error) {
	q := r.URL.Query()
	var f *scimfilter.Filter
	if raw := q.Get("filter"); raw != "" {
		var err error
		if f, err = scimfilter.Parse(raw); err != nil {
			return nil, 0, 0, badSCIM("invalidFilter", "the filter is not one Gatehouse understands")
		}
	}
	start, count := 1, maxResults
	if v := q.Get("startIndex"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, 0, 0, badSCIM("invalidValue", "startIndex is not a number")
		}
		start = max(1, n)
	}
	if v := q.Get("count"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, 0, 0, badSCIM("invalidValue", "count is not a number")
		}
		count = min(max(0, n), maxResults)
	}
	return f, start, count, nil
}

func (s *Server) scimGetUser(w http.ResponseWriter, r *http.Request) {
	pu, err := s.store.ProvisionedUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.scimFail(w, err)
		return
	}
	u, err := s.scimUserOf(r.Context(), pu)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	writeSCIM(w, http.StatusOK, u)
}

func (s *Server) scimCreateUser(w http.ResponseWriter, r *http.Request) {
	var in scimUser
	if err := scimDecode(w, r, &in); err != nil {
		s.scimFail(w, err)
		return
	}
	f, err := s.scimFieldsOf(&in)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	ctx := r.Context()
	cl := scimClientOf(r)
	c := f.change
	n := &store.NewProvisionedUser{UserName: c.UserName, ExternalID: c.ExternalID, GivenName: c.GivenName, FamilyName: c.FamilyName,
		ClientID: cl.ID, Email: c.Email, Name: c.Name, EmailVerified: c.EmailVerified, Disabled: !f.active}
	if up := s.cfg().SCIM.LinkUpstream; up != "" && c.ExternalID != "" {
		n.Upstream, n.Subject = up, c.ExternalID
	}
	pu, err := s.store.CreateProvisionedUser(ctx, n)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	s.audit(r, store.AuditEvent{Event: "user_created", UserID: pu.User.ID, Detail: map[string]any{"by": "scim", "scim_client": cl.ID}})
	if len(f.attrs) > 0 {
		if err := s.SetUserAttributes(ctx, pu.User.ID, f.attrs, false, "scim"); err != nil {
			s.scimFail(w, err)
			return
		}
	}
	out, err := s.scimUserOf(ctx, pu)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	w.Header().Set("Location", out.Meta.Location)
	writeSCIM(w, http.StatusCreated, out)
}

func (s *Server) scimReplaceUser(w http.ResponseWriter, r *http.Request) {
	var in scimUser
	if err := scimDecode(w, r, &in); err != nil {
		s.scimFail(w, err)
		return
	}
	s.scimSaveUser(w, r, r.PathValue("id"), &in)
}

func (s *Server) scimPatchUser(w http.ResponseWriter, r *http.Request) {
	var p scimPatch
	if err := scimDecode(w, r, &p); err != nil {
		s.scimFail(w, err)
		return
	}
	if !slices.Contains(p.Schemas, scimPatchSchema) || len(p.Operations) == 0 {
		s.scimFail(w, badSCIM("invalidSyntax", "a PatchOp with Operations is required"))
		return
	}
	pu, err := s.store.ProvisionedUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.scimFail(w, err)
		return
	}
	u, err := s.scimUserOf(r.Context(), pu)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	for _, op := range p.Operations {
		if err := patchUser(u, op); err != nil {
			s.scimFail(w, err)
			return
		}
	}
	s.scimSaveUser(w, r, pu.User.ID, u)
}

// scimSaveUser makes a provisioned user what the resource says (a PUT, or a PATCH applied).
func (s *Server) scimSaveUser(w http.ResponseWriter, r *http.Request, id string, in *scimUser) {
	ctx := r.Context()
	before, err := s.store.ProvisionedUser(ctx, id)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	f, err := s.scimFieldsOf(in)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	if err := s.store.UpdateProvisionedUser(ctx, id, &f.change); err != nil {
		s.scimFail(w, err)
		return
	}
	cl := scimClientOf(r)
	b := before.User
	if b.Email != f.change.Email || b.Name != f.change.Name || before.SCIM.UserName != f.change.UserName || before.SCIM.ExternalID != f.change.ExternalID ||
		before.SCIM.GivenName != f.change.GivenName || before.SCIM.FamilyName != f.change.FamilyName {
		s.audit(r, store.AuditEvent{Event: "profile_updated", UserID: id, Detail: map[string]any{"by": "scim", "scim_client": cl.ID}})
	}
	if f.attrs != nil {
		have, err := s.UserAttributes(ctx, id)
		if err != nil {
			s.scimFail(w, err)
			return
		}
		changed := Attributes{}
		for name, v := range f.attrs {
			old, ok := have[name]
			if string(v) == "null" && !ok {
				continue
			}
			if ok && string(old) == string(v) {
				continue
			}
			changed[name] = v
		}
		if len(changed) > 0 {
			if err := s.SetUserAttributes(ctx, id, changed, false, "scim"); err != nil {
				s.scimFail(w, err)
				return
			}
		}
	}
	if b.Disabled == f.active {
		if err := s.store.SetUserDisabled(ctx, id, !f.active); err != nil {
			s.scimFail(w, err)
			return
		}
		s.deliveries.poke()
		event := "user_enabled"
		if !f.active {
			event = "user_disabled"
		}
		s.audit(r, store.AuditEvent{Event: event, UserID: id, Detail: map[string]any{"by": "scim", "scim_client": cl.ID}})
	}
	pu, err := s.store.ProvisionedUser(ctx, id)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	out, err := s.scimUserOf(ctx, pu)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	writeSCIM(w, http.StatusOK, out)
}

// scimDeleteUser deletes the user, or (scim.delete: disable, the default) disables the
// account and forgets that SCIM provisioned it: either way the resource is gone.
func (s *Server) scimDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if _, err := s.store.ProvisionedUser(ctx, id); err != nil {
		s.scimFail(w, err)
		return
	}
	cl := scimClientOf(r)
	defer s.deliveries.poke()
	if s.cfg().SCIM.Delete == config.SCIMDeleteDelete {
		if err := s.store.DeleteUser(ctx, id); err != nil {
			s.scimFail(w, err)
			return
		}
		s.audit(r, store.AuditEvent{Event: "account_deleted", UserID: id, Detail: map[string]any{"by": "scim", "scim_client": cl.ID}})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.store.SetUserDisabled(ctx, id, true); err != nil {
		s.scimFail(w, err)
		return
	}
	if err := s.store.UnprovisionUser(ctx, id); err != nil {
		s.scimFail(w, err)
		return
	}
	s.audit(r, store.AuditEvent{Event: "user_disabled", UserID: id, Detail: map[string]any{"by": "scim", "scim_client": cl.ID, "reason": "deleted"}})
	w.WriteHeader(http.StatusNoContent)
}

// ---- user PATCH ------------------------------------------------------------------------------

// scimPath is a PATCH path: an attribute, a value filter on a multi-valued one, and a
// sub-attribute (emails[type eq "work"].value).
type scimPath struct {
	attr   string // normalized (normSCIMPath)
	filter *scimfilter.Filter
	sub    string
}

// normSCIMPath lowercases an attribute path and drops the core schema's URN; the
// enterprise extension's attributes keep theirs.
func normSCIMPath(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	for _, core := range []string{scimUserSchema, scimGroupSchema} {
		if rest, ok := strings.CutPrefix(p, strings.ToLower(core)+":"); ok {
			return rest
		}
	}
	return p
}

func parseSCIMPath(raw string) (*scimPath, error) {
	if len(raw) > 512 {
		return nil, badSCIM("invalidPath", "the path is too long")
	}
	p := &scimPath{}
	if i := strings.IndexByte(raw, '['); i >= 0 {
		j := strings.LastIndexByte(raw, ']')
		if j < i {
			return nil, badSCIM("invalidPath", "unbalanced brackets in the path")
		}
		f, err := scimfilter.Parse(raw[i+1 : j])
		if err != nil {
			return nil, badSCIM("invalidPath", "the path's filter is not one Gatehouse understands")
		}
		p.attr, p.filter = normSCIMPath(raw[:i]), f
		rest := raw[j+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ".") {
				return nil, badSCIM("invalidPath", "unexpected text after the path's filter")
			}
			p.sub = strings.ToLower(rest[1:])
		}
		return p, nil
	}
	p.attr = normSCIMPath(raw)
	if p.attr == "" {
		return nil, badSCIM("invalidPath", "empty path")
	}
	return p, nil
}

func decodeValue[T any](raw json.RawMessage, path string) (T, error) {
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, badSCIM("invalidValue", "the value for "+path+" has the wrong type")
	}
	return v, nil
}

// patchUser applies one PATCH operation to a User resource.
func patchUser(u *scimUser, op scimPatchOp) error {
	kind := strings.ToLower(op.Op)
	if kind != "add" && kind != "replace" && kind != "remove" {
		return badSCIM("invalidSyntax", "op must be add, replace or remove")
	}
	if op.Path == "" {
		if kind == "remove" {
			return badSCIM("noTarget", "remove needs a path")
		}
		// Without a path, the value is an object of attributes to set (Entra ID and Okta
		// send {"active": false} this way). Its keys are attribute paths (Entra ID writes
		// "name.givenName" and extension URNs as keys), so it is read as a map of them.
		var attrs map[string]json.RawMessage
		if err := json.Unmarshal(op.Value, &attrs); err != nil {
			return badSCIM("invalidValue", "a patch without a path needs an object value")
		}
		keys := make([]string, 0, len(attrs))
		for k := range attrs {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if strings.EqualFold(k, config.SCIMEnterprise) {
				// The extension as an object: each of its attributes.
				var ext map[string]json.RawMessage // (attribute names as keys, likewise)
				if err := json.Unmarshal(attrs[k], &ext); err != nil {
					return badSCIM("invalidValue", "the enterprise extension must be an object")
				}
				for ek, ev := range ext {
					if err := patchUserPath(u, kind, config.SCIMEnterprise+":"+ek, ev); err != nil {
						return err
					}
				}
				continue
			}
			if err := patchUserPath(u, kind, k, attrs[k]); err != nil {
				return err
			}
		}
		return nil
	}
	return patchUserPath(u, kind, op.Path, op.Value)
}

func patchUserPath(u *scimUser, kind, rawPath string, value json.RawMessage) error {
	p, err := parseSCIMPath(rawPath)
	if err != nil {
		return err
	}
	if kind != "remove" && len(value) == 0 {
		return badSCIM("invalidValue", "a value is required for "+rawPath)
	}
	setString := func(dst *string) error {
		if kind == "remove" {
			*dst = ""
			return nil
		}
		v, err := decodeValue[string](value, rawPath)
		if err == nil {
			*dst = v
		}
		return err
	}
	name := func() *scimName {
		if u.Name == nil {
			u.Name = &scimName{}
		}
		return u.Name
	}
	switch p.attr {
	case "active":
		if kind == "remove" {
			return nil
		}
		v, err := decodeValue[scimBool](value, rawPath)
		if err == nil {
			u.Active = &v
		}
		return err
	case "username":
		if kind == "remove" {
			return badSCIM("mutability", "userName is required")
		}
		return setString(&u.UserName)
	case "displayname":
		return setString(&u.DisplayName)
	case "externalid":
		return setString(&u.ExternalID)
	case "name":
		if kind == "remove" {
			u.Name = nil
			return nil
		}
		v, err := decodeValue[scimName](value, rawPath)
		if err != nil {
			return err
		}
		if kind == "replace" {
			u.Name = &v
			return nil
		}
		n := name()
		if v.GivenName != "" {
			n.GivenName = v.GivenName
		}
		if v.FamilyName != "" {
			n.FamilyName = v.FamilyName
		}
		if v.Formatted != "" {
			n.Formatted = v.Formatted
		}
		return nil
	case "name.givenname":
		return setString(&name().GivenName)
	case "name.familyname":
		return setString(&name().FamilyName)
	case "name.formatted":
		return setString(&name().Formatted)
	case "emails":
		return patchEmails(u, kind, p, value, rawPath)
	case "emails.value":
		return patchEmails(u, kind, &scimPath{attr: "emails", filter: scimfilter.Present("value"), sub: "value"}, value, rawPath)
	case "groups":
		return badSCIM("mutability", "a user's groups are changed through the groups")
	}
	for _, a := range config.SCIMAttributes {
		if strings.EqualFold(a, p.attr) || strings.EqualFold(a, p.attr+".value") || strings.EqualFold(a+".value", p.attr) {
			return setString(scimMapped(u, a, true))
		}
	}
	// Anything else (phone numbers, addresses, photos...) Gatehouse doesn't keep: accepted
	// and dropped, as it would be at a create.
	return nil
}

func patchEmails(u *scimUser, kind string, p *scimPath, value json.RawMessage, rawPath string) error {
	if p.filter == nil {
		switch kind {
		case "remove":
			u.Emails = nil
			return nil
		}
		list, err := decodeValue[[]scimEmail](value, rawPath)
		if err != nil {
			one, err2 := decodeValue[scimEmail](value, rawPath)
			if err2 != nil {
				return err
			}
			list = []scimEmail{one}
		}
		if kind == "replace" {
			u.Emails = list
		} else {
			u.Emails = append(u.Emails, list...)
		}
		return nil
	}
	matches := func(e scimEmail) bool {
		return p.filter.MatchElement(scimfilter.Element{Value: e.Value, Type: e.Type, Primary: bool(e.Primary)})
	}
	if kind == "remove" {
		u.Emails = slices.DeleteFunc(u.Emails, matches)
		return nil
	}
	found := false
	for i := range u.Emails {
		if !matches(u.Emails[i]) {
			continue
		}
		found = true
		if err := setEmailPart(&u.Emails[i], p.sub, value, rawPath); err != nil {
			return err
		}
	}
	if !found {
		// emails[type eq "work"].value on a user without one adds it, of that type.
		e := scimEmail{}
		if typ, ok := p.filter.Equals("type"); ok {
			e.Type = typ
		}
		if err := setEmailPart(&e, p.sub, value, rawPath); err != nil {
			return err
		}
		u.Emails = append(u.Emails, e)
	}
	return nil
}

func setEmailPart(e *scimEmail, sub string, value json.RawMessage, rawPath string) error {
	switch sub {
	case "", "value":
		if sub == "" {
			v, err := decodeValue[scimEmail](value, rawPath)
			if err != nil {
				return err
			}
			*e = v
			return nil
		}
		v, err := decodeValue[string](value, rawPath)
		e.Value = v
		return err
	case "type":
		v, err := decodeValue[string](value, rawPath)
		e.Type = v
		return err
	case "primary":
		v, err := decodeValue[scimBool](value, rawPath)
		e.Primary = v
		return err
	}
	return badSCIM("invalidPath", "emails have no "+sub)
}

// userAttrs exposes a User resource to filters.
type userAttrs struct{ u *scimUser }

func (a userAttrs) Values(path string) []string {
	u := a.u
	one := func(v string) []string {
		if v == "" {
			return nil
		}
		return []string{v}
	}
	switch p := normSCIMPath(path); p {
	case "id":
		return one(u.ID)
	case "externalid":
		return one(u.ExternalID)
	case "username":
		return one(u.UserName)
	case "displayname":
		return one(u.DisplayName)
	case "name.givenname", "name.familyname", "name.formatted":
		if u.Name == nil {
			return nil
		}
		return one(map[string]string{"name.givenname": u.Name.GivenName, "name.familyname": u.Name.FamilyName, "name.formatted": u.Name.Formatted}[p])
	case "emails", "emails.value":
		var out []string
		for _, e := range u.Emails {
			out = append(out, e.Value)
		}
		return out
	case "emails.type":
		var out []string
		for _, e := range u.Emails {
			out = append(out, e.Type)
		}
		return out
	case "active":
		if u.Active != nil && bool(*u.Active) {
			return []string{"true"}
		}
		return []string{"false"}
	case "meta.created":
		return one(u.Meta.Created)
	case "meta.lastmodified":
		return one(u.Meta.LastModified)
	case "groups", "groups.value":
		var out []string
		for _, g := range u.Groups {
			out = append(out, g.Value)
		}
		return out
	default:
		for _, attr := range config.SCIMAttributes {
			if strings.EqualFold(attr, p) {
				if v := scimMapped(u, attr, false); v != nil {
					return one(*v)
				}
			}
		}
	}
	return nil
}

func (a userAttrs) Elements(attr string) []scimfilter.Element {
	var out []scimfilter.Element
	switch normSCIMPath(attr) {
	case "emails":
		for _, e := range a.u.Emails {
			out = append(out, scimfilter.Element{Value: e.Value, Type: e.Type, Primary: bool(e.Primary)})
		}
	case "groups":
		for _, g := range a.u.Groups {
			out = append(out, scimfilter.Element{Value: g.Value, Display: g.Display, Exact: true})
		}
	}
	return out
}

func (a userAttrs) CaseExact(path string) bool {
	switch normSCIMPath(path) {
	case "id", "externalid", "groups", "groups.value":
		return true
	}
	return false
}

// ---- groups --------------------------------------------------------------------------------

func (s *Server) scimGroupOf(ctx context.Context, g *store.ProvisionedGroup, members bool) (*scimGroup, error) {
	out := &scimGroup{Schemas: []string{scimGroupSchema}, ID: g.Group.ID, ExternalID: g.SCIM.ExternalID, DisplayName: g.SCIM.DisplayName,
		Meta: &scimMeta{ResourceType: "Group", Created: scimTime(g.SCIM.CreatedAt), LastModified: scimTime(g.SCIM.UpdatedAt), Location: s.scimLocation("Groups", g.Group.ID)}}
	if members {
		for _, id := range g.Members {
			pu, err := s.store.ProvisionedUser(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			display := pu.User.Name
			if display == "" {
				display = pu.SCIM.UserName
			}
			out.Members = append(out.Members, scimRef{Value: id, Display: display, Ref: s.scimLocation("Users", id), Type: "User"})
		}
	}
	return out, nil
}

// excludesMembers reports whether the request asks for groups without their members
// (excludedAttributes=members, as Entra ID does).
func excludesMembers(r *http.Request) bool {
	for _, a := range strings.Split(r.URL.Query().Get("excludedAttributes"), ",") {
		if n := normSCIMPath(a); n == "members" || strings.HasPrefix(n, "members.") {
			return true
		}
	}
	return false
}

func (s *Server) scimListGroups(w http.ResponseWriter, r *http.Request) {
	filter, start, count, err := scimListParams(r, s.cfg().SCIM.MaxResults)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	all, err := s.store.ProvisionedGroups(r.Context())
	if err != nil {
		s.scimFail(w, err)
		return
	}
	var matched []*scimGroup
	for _, pg := range all {
		g, err := s.scimGroupOf(r.Context(), pg, true)
		if err != nil {
			s.scimFail(w, err)
			return
		}
		if filter == nil || filter.Match(groupAttrs{g}) {
			if excludesMembers(r) {
				g.Members = nil
			}
			matched = append(matched, g)
		}
	}
	writeSCIM(w, http.StatusOK, page(matched, start, count))
}

func (s *Server) scimGetGroup(w http.ResponseWriter, r *http.Request) {
	pg, err := s.store.ProvisionedGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		s.scimFail(w, err)
		return
	}
	g, err := s.scimGroupOf(r.Context(), pg, !excludesMembers(r))
	if err != nil {
		s.scimFail(w, err)
		return
	}
	writeSCIM(w, http.StatusOK, g)
}

// groupName is a Gatehouse group name for a display name: letters, digits and _ . -, the
// rest as "-", with a number added when the name is taken.
func (s *Server) groupName(ctx context.Context, display string) (string, error) {
	var b strings.Builder
	dash := false
	for _, r := range display {
		ok := r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-')
		switch {
		case ok:
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	base := strings.Trim(b.String(), "-.")
	if len(base) > 56 {
		base = strings.Trim(base[:56], "-.")
	}
	if base == "" || !config.GroupNameRe.MatchString(base) {
		base = "group"
	}
	for i := 1; i <= 100; i++ {
		name := base
		if i > 1 {
			name = base + "-" + strconv.Itoa(i)
		}
		if s.cfg().ConfigGroup(name) != nil {
			continue
		}
		if _, err := s.store.GroupByName(ctx, name); errors.Is(err, store.ErrNotFound) {
			return name, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", store.ErrConflict
}

func memberIDs(refs []scimRef) []string {
	out := make([]string, 0, len(refs))
	for _, m := range refs {
		if m.Value != "" {
			out = append(out, m.Value)
		}
	}
	return out
}

func (s *Server) scimCreateGroup(w http.ResponseWriter, r *http.Request) {
	var in scimGroup
	if err := scimDecode(w, r, &in); err != nil {
		s.scimFail(w, err)
		return
	}
	display := strings.TrimSpace(in.DisplayName)
	if display == "" || len(display) > 256 {
		s.scimFail(w, badSCIM("invalidValue", "displayName is required (at most 256 characters)"))
		return
	}
	ctx := r.Context()
	name, err := s.groupName(ctx, display)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	cl := scimClientOf(r)
	members := memberIDs(in.Members)
	pg, err := s.store.CreateProvisionedGroup(ctx, name, display, strings.TrimSpace(in.ExternalID), cl.ID, members)
	if errors.Is(err, store.ErrNotFound) {
		err = badSCIM("invalidValue", "members: not a user provisioned here")
	}
	if err != nil {
		s.scimFail(w, err)
		return
	}
	s.audit(r, store.AuditEvent{Event: "group_created", Detail: map[string]any{"by": "scim", "scim_client": cl.ID, "group": name}})
	for _, m := range pg.Members {
		s.audit(r, store.AuditEvent{Event: "group_member_added", UserID: m, Detail: map[string]any{"by": "scim", "scim_client": cl.ID, "group": name}})
	}
	out, err := s.scimGroupOf(ctx, pg, true)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	w.Header().Set("Location", out.Meta.Location)
	writeSCIM(w, http.StatusCreated, out)
}

func (s *Server) scimReplaceGroup(w http.ResponseWriter, r *http.Request) {
	var in scimGroup
	if err := scimDecode(w, r, &in); err != nil {
		s.scimFail(w, err)
		return
	}
	display := strings.TrimSpace(in.DisplayName)
	if display == "" || len(display) > 256 {
		s.scimFail(w, badSCIM("invalidValue", "displayName is required (at most 256 characters)"))
		return
	}
	ext := strings.TrimSpace(in.ExternalID)
	members := memberIDs(in.Members)
	s.scimChangeGroup(w, r, &store.GroupChangeSCIM{DisplayName: &display, ExternalID: &ext, Members: &members})
}

// scimGroupPatchValue is a group PATCH's value without a path (Okta sends
// {"id": ..., "displayName": ...}).
type scimGroupPatchValue struct {
	DisplayName *string    `json:"displayName"`
	ExternalID  *string    `json:"externalId"`
	Members     *[]scimRef `json:"members"`
}

func (s *Server) scimPatchGroup(w http.ResponseWriter, r *http.Request) {
	var p scimPatch
	if err := scimDecode(w, r, &p); err != nil {
		s.scimFail(w, err)
		return
	}
	if !slices.Contains(p.Schemas, scimPatchSchema) || len(p.Operations) == 0 {
		s.scimFail(w, badSCIM("invalidSyntax", "a PatchOp with Operations is required"))
		return
	}
	pg, err := s.store.ProvisionedGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		s.scimFail(w, err)
		return
	}
	c := &store.GroupChangeSCIM{}
	members := slices.Clone(pg.Members)
	membersChanged := false
	for _, op := range p.Operations {
		kind := strings.ToLower(op.Op)
		if kind != "add" && kind != "replace" && kind != "remove" {
			s.scimFail(w, badSCIM("invalidSyntax", "op must be add, replace or remove"))
			return
		}
		if op.Path == "" {
			if kind == "remove" {
				s.scimFail(w, badSCIM("noTarget", "remove needs a path"))
				return
			}
			v, err := decodeValue[scimGroupPatchValue](op.Value, "the group")
			if err != nil {
				s.scimFail(w, err)
				return
			}
			if v.DisplayName != nil {
				c.DisplayName = v.DisplayName
			}
			if v.ExternalID != nil {
				c.ExternalID = v.ExternalID
			}
			if v.Members != nil {
				ids := memberIDs(*v.Members)
				if kind == "replace" {
					members = ids
				} else {
					members = append(members, ids...)
				}
				membersChanged = true
			}
			continue
		}
		path, err := parseSCIMPath(op.Path)
		if err != nil {
			s.scimFail(w, err)
			return
		}
		switch path.attr {
		case "displayname":
			if kind == "remove" {
				s.scimFail(w, badSCIM("mutability", "displayName is required"))
				return
			}
			v, err := decodeValue[string](op.Value, op.Path)
			if err != nil {
				s.scimFail(w, err)
				return
			}
			c.DisplayName = &v
		case "externalid":
			v := ""
			if kind != "remove" {
				if v, err = decodeValue[string](op.Value, op.Path); err != nil {
					s.scimFail(w, err)
					return
				}
			}
			c.ExternalID = &v
		case "members":
			membersChanged = true
			var refs []scimRef
			if len(op.Value) > 0 && string(op.Value) != "null" {
				if refs, err = decodeValue[[]scimRef](op.Value, op.Path); err != nil {
					one, err2 := decodeValue[scimRef](op.Value, op.Path)
					if err2 != nil {
						s.scimFail(w, err)
						return
					}
					refs = []scimRef{one}
				}
			}
			ids := memberIDs(refs)
			switch {
			case kind == "remove" && path.filter != nil:
				// members[value eq "..."]: the members the filter matches.
				members = slices.DeleteFunc(members, func(id string) bool {
					return path.filter.MatchElement(scimfilter.Element{Value: id, Exact: true})
				})
			case kind == "remove" && len(ids) > 0:
				// Entra ID: path "members" with the members to remove as the value.
				members = slices.DeleteFunc(members, func(id string) bool { return slices.Contains(ids, id) })
			case kind == "remove":
				members = nil
			case kind == "replace":
				members = ids
			default:
				members = append(members, ids...)
			}
		default:
			s.scimFail(w, badSCIM("invalidPath", "groups have no "+op.Path+" that can be changed"))
			return
		}
	}
	if membersChanged {
		c.Members = &members
	}
	s.scimChangeGroup(w, r, c)
}

// scimChangeGroup applies a change to a provisioned group and answers with the group.
func (s *Server) scimChangeGroup(w http.ResponseWriter, r *http.Request, c *store.GroupChangeSCIM) {
	ctx := r.Context()
	id := r.PathValue("id")
	before, err := s.store.ProvisionedGroup(ctx, id)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	if c.DisplayName != nil {
		d := strings.TrimSpace(*c.DisplayName)
		if d == "" || len(d) > 256 {
			s.scimFail(w, badSCIM("invalidValue", "displayName is required (at most 256 characters)"))
			return
		}
		c.DisplayName = &d
	}
	err = s.store.UpdateProvisionedGroup(ctx, id, c)
	if errors.Is(err, store.ErrNotFound) {
		err = badSCIM("invalidValue", "members: not a user provisioned here")
	}
	if err != nil {
		s.scimFail(w, err)
		return
	}
	after, err := s.store.ProvisionedGroup(ctx, id)
	if err != nil {
		s.scimFail(w, err)
		return
	}
	cl := scimClientOf(r)
	name := after.Group.Name
	if after.SCIM.DisplayName != before.SCIM.DisplayName || after.SCIM.ExternalID != before.SCIM.ExternalID {
		s.audit(r, store.AuditEvent{Event: "group_updated", Detail: map[string]any{"by": "scim", "scim_client": cl.ID, "group": name}})
	}
	for _, m := range after.Members {
		if !slices.Contains(before.Members, m) {
			s.audit(r, store.AuditEvent{Event: "group_member_added", UserID: m, Detail: map[string]any{"by": "scim", "scim_client": cl.ID, "group": name}})
		}
	}
	for _, m := range before.Members {
		if !slices.Contains(after.Members, m) {
			s.audit(r, store.AuditEvent{Event: "group_member_removed", UserID: m, Detail: map[string]any{"by": "scim", "scim_client": cl.ID, "group": name}})
		}
	}
	out, err := s.scimGroupOf(ctx, after, !excludesMembers(r))
	if err != nil {
		s.scimFail(w, err)
		return
	}
	writeSCIM(w, http.StatusOK, out)
}

func (s *Server) scimDeleteGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pg, err := s.store.ProvisionedGroup(ctx, r.PathValue("id"))
	if err != nil {
		s.scimFail(w, err)
		return
	}
	if err := s.store.DeleteProvisionedGroup(ctx, pg.Group.ID); err != nil {
		s.scimFail(w, err)
		return
	}
	s.audit(r, store.AuditEvent{Event: "group_deleted", Detail: map[string]any{"by": "scim", "scim_client": scimClientOf(r).ID, "group": pg.Group.Name}})
	w.WriteHeader(http.StatusNoContent)
}

// groupAttrs exposes a Group resource to filters.
type groupAttrs struct{ g *scimGroup }

func (a groupAttrs) Values(path string) []string {
	g := a.g
	switch normSCIMPath(path) {
	case "id":
		return []string{g.ID}
	case "externalid":
		if g.ExternalID != "" {
			return []string{g.ExternalID}
		}
	case "displayname":
		return []string{g.DisplayName}
	case "members", "members.value":
		return memberIDs(g.Members)
	case "meta.created":
		return []string{g.Meta.Created}
	case "meta.lastmodified":
		return []string{g.Meta.LastModified}
	}
	return nil
}

func (a groupAttrs) Elements(attr string) []scimfilter.Element {
	if normSCIMPath(attr) != "members" {
		return nil
	}
	var out []scimfilter.Element
	for _, m := range a.g.Members {
		out = append(out, scimfilter.Element{Value: m.Value, Display: m.Display, Type: m.Type, Exact: true})
	}
	return out
}

func (a groupAttrs) CaseExact(path string) bool {
	switch normSCIMPath(path) {
	case "id", "externalid", "members", "members.value":
		return true
	}
	return false
}
