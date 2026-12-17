package server

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// The authorization model at request time: who a user is to the access rules (their IDs,
// address and groups), the roles they have, and the claims their tokens carry.

// principal is what rules and claims know about one user, loaded once for a request.
type principal struct {
	user *store.User
	sub  config.Subject
	// paths are the paths (/parent/child) of the groups the user is a direct member of.
	paths    []string
	assigned []*store.RoleAssignment
}

// groupNode is one group of the realm's tree: configured or kept in the database.
type groupNode struct {
	name, parent string
	configured   bool
}

// groupTree is every group of the realm by name. A configured group wins over a database
// group of the same name (the admin API refuses to make one, but the config may add one later).
func (s *Server) groupTree(ctx context.Context) (map[string]*groupNode, []*store.Group, error) {
	tree := map[string]*groupNode{}
	for _, g := range s.cfg().Groups {
		tree[g.Name] = &groupNode{name: g.Name, parent: g.Parent, configured: true}
	}
	dbGroups, err := s.store.Groups(ctx)
	if err != nil {
		return nil, nil, err
	}
	byID := map[string]*store.Group{}
	for _, g := range dbGroups {
		byID[g.ID] = g
	}
	for _, g := range dbGroups {
		if _, ok := tree[g.Name]; ok {
			s.log.Warn("a database group has the name of a configured group; the configured one applies", "group", g.Name)
			continue
		}
		n := &groupNode{name: g.Name}
		if p := byID[g.ParentID]; p != nil {
			n.parent = p.Name
		}
		tree[g.Name] = n
	}
	return tree, dbGroups, nil
}

// ancestors returns name and the groups above it, nearest first.
func ancestors(tree map[string]*groupNode, name string) []string {
	var out []string
	seen := map[string]bool{}
	for n := tree[name]; n != nil && !seen[n.name] && len(out) < config.MaxGroupDepth; n = tree[n.parent] {
		seen[n.name] = true
		out = append(out, n.name)
	}
	return out
}

// groupPath is /top/.../name.
func groupPath(tree map[string]*groupNode, name string) string {
	a := ancestors(tree, name)
	slices.Reverse(a)
	return "/" + strings.Join(a, "/")
}

// principalOf loads what rules know about a user.
func (s *Server) principalOf(ctx context.Context, u *store.User) *principal {
	p := &principal{user: u}
	keys, err := s.store.IdentityKeys(ctx, u.ID)
	if err != nil {
		s.dbWarn("sign-ins of a user not read", err)
	}
	p.sub = config.Subject{IDs: append([]string{u.ID}, keys...), Email: u.Email, EmailVerified: u.EmailVerified}
	tree, dbGroups, err := s.groupTree(ctx)
	if err != nil {
		s.dbWarn("groups not read", err)
		tree = map[string]*groupNode{}
	}
	var direct []string
	if ids, err := s.store.UserGroupIDs(ctx, u.ID); err != nil {
		s.dbWarn("group memberships not read", err)
	} else {
		for _, g := range dbGroups {
			if slices.Contains(ids, g.ID) {
				if n := tree[g.Name]; n != nil && !n.configured {
					direct = append(direct, g.Name)
				}
			}
		}
	}
	// A configured group's members are the users its rule matches (a rule that can't name
	// groups, so this needs nothing else about the user's groups).
	for _, g := range s.cfg().Groups {
		if g.Members != nil && g.Members.Allows(&p.sub) {
			direct = append(direct, g.Name)
		}
	}
	have := map[string]bool{}
	for _, name := range direct {
		p.paths = append(p.paths, groupPath(tree, name))
		for _, a := range ancestors(tree, name) {
			have[a] = true
		}
	}
	for name := range have {
		p.sub.Groups = append(p.sub.Groups, name)
	}
	sort.Strings(p.sub.Groups)
	sort.Strings(p.paths)
	if p.assigned, err = s.store.RoleAssignments(ctx, u.ID); err != nil {
		s.dbWarn("role assignments not read", err)
	}
	return p
}

// Role assignment targets: whose role an assignment is.
func clientTarget(id string) string    { return "client:" + id }
func resourceTarget(url string) string { return "resource:" + url }

func (p *principal) assignedTo(target string) []string {
	var out []string
	for _, a := range p.assigned {
		if a.Target == target {
			out = append(out, a.Role)
		}
	}
	return out
}

// realmRoles are the realm roles the user has.
func (s *Server) realmRoles(p *principal) []string {
	return s.cfg().RolesFor(&p.sub, p.assignedTo(""))
}

// audienceRoles are the roles of a token's audience the user has: the resource's, or the
// (configured) client's when there is no resource. nil when the audience has none.
func (s *Server) audienceRoles(p *principal, cl *client, res *config.Resource) (aud string, roles []string) {
	switch {
	case res != nil:
		aud, roles = res.URL, res.Roles.Granted(&p.sub, p.assignedTo(resourceTarget(res.URL)))
	case cl.Config != nil:
		aud, roles = cl.ID, cl.Config.Roles.Granted(&p.sub, p.assignedTo(clientTarget(cl.ID)))
	}
	if len(roles) == 0 {
		return "", nil
	}
	return aud, roles
}

// rolesFor are a user's realm roles (for the account page, and exchanged tokens).
func (s *Server) rolesFor(ctx context.Context, u *store.User) []string {
	return s.realmRoles(s.principalOf(ctx, u))
}

// groupsClaim is the groups claim of a client that takes it: names (inherited ones too) or
// paths of direct memberships.
func groupsClaim(p *principal, format string) []string {
	if format == "paths" {
		return slices.Clone(p.paths)
	}
	return slices.Clone(p.sub.Groups)
}

// resourceAccess is the resource_access claim: the token audience's own roles, under the
// audience (a client ID or a resource URL). It holds one member, but its key is the
// audience, so it is a map.
type resourceAccess map[string]audienceRoles

type audienceRoles struct {
	Roles []string `json:"roles"`
}

func newResourceAccess(aud string, roles []string) resourceAccess {
	if aud == "" {
		return nil
	}
	return resourceAccess{aud: {Roles: roles}}
}

// orgClaims are the organization claims of a sign-in for an organization.
type orgClaims struct {
	ID    string
	Slug  string
	Name  string
	Roles []string
}

// orgFor returns the organization a grant is for, while the user is still a member: nil
// otherwise.
func (s *Server) orgFor(ctx context.Context, orgID, userID string) *orgClaims {
	if orgID == "" || !s.cfg().Organizations.Enabled {
		return nil
	}
	o, err := s.store.Org(ctx, orgID)
	if err != nil || o.ID != orgID {
		return nil
	}
	m, err := s.store.OrgMembership(ctx, o.ID, userID)
	if err != nil {
		return nil
	}
	return &orgClaims{ID: o.ID, Slug: o.Slug, Name: o.Name, Roles: m.AllRoles()}
}

// extraClaims are the claims claim mappers add: their names are configured, so the set is
// open-ended. Each value is JSON.
type extraClaims map[string]json.RawMessage

// mappedClaims are the claims a list of mappers adds to one kind of token.
func (s *Server) mappedClaims(ctx context.Context, p *principal, mappers []*config.ClaimMapper, scopes []string, kind string) extraClaims {
	var out extraClaims
	var attrs []*store.UserAttribute
	attrsRead := false
	upstream := map[string]map[string]json.RawMessage{}
	for _, m := range mappers {
		if !m.In(kind) || (m.Scope != "" && !slices.Contains(scopes, m.Scope)) {
			continue
		}
		var v json.RawMessage
		switch {
		case m.Attribute != "":
			if !attrsRead {
				var err error
				if attrs, err = s.store.UserAttributes(ctx, p.user.ID); err != nil {
					s.dbWarn("attributes not read", err)
				}
				attrsRead = true
			}
			for _, a := range attrs {
				if a.Name == m.Attribute {
					v = a.Value
				}
			}
		case m.Groups != "":
			v, _ = json.Marshal(groupsClaim(p, m.Groups))
		case m.UpstreamClaim != "":
			claims, ok := upstream[m.Upstream]
			if !ok {
				// The provider's claims as it sent them: an object of arbitrary members.
				raw, err := s.store.UpstreamClaims(ctx, p.user.ID, m.Upstream)
				if err != nil {
					s.dbWarn("upstream claims not read", err)
				}
				json.Unmarshal(raw, &claims)
				upstream[m.Upstream] = claims
			}
			v = claims[m.UpstreamClaim]
		default:
			v = m.Constant()
		}
		if len(v) == 0 || bytes.Equal(v, []byte("null")) {
			continue
		}
		if out == nil {
			out = extraClaims{}
		}
		out[m.Claim] = v
	}
	return out
}

// withExtra is the JSON of a claims struct with the extra claims added. Extra claims never
// replace a claim the struct has (the config refuses mappers for those names anyway).
func withExtra(base []byte, err error, extra extraClaims) ([]byte, error) {
	if err != nil || len(extra) == 0 {
		return base, err
	}
	// The struct's claims and the extra ones, merged: an object of arbitrary members.
	var all map[string]json.RawMessage
	if err := json.Unmarshal(base, &all); err != nil {
		return nil, err
	}
	for k, v := range extra {
		if _, taken := all[k]; !taken {
			all[k] = v
		}
	}
	return json.Marshal(all)
}

// mappersOf are a configured client's claim mappers.
func (c *client) mappers() []*config.ClaimMapper {
	if c.Config == nil {
		return nil
	}
	return c.Config.Claims
}

// groupsFormat is how the client takes the groups claim ("" when it doesn't).
func (c *client) groupsFormat() string {
	if c.Config == nil {
		return ""
	}
	return c.Config.GroupsClaim
}

// fillAccess adds the authorization claims to a user's access token: the audience's own
// roles, groups, the organization and mapped claims.
func (s *Server) fillAccess(ctx context.Context, at *AccessClaims, p *principal, cl *client, res *config.Resource, scopes []string, orgID string) {
	at.Roles = s.realmRoles(p)
	at.ResourceAccess = newResourceAccess(s.audienceRoles(p, cl, res))
	if f := cl.groupsFormat(); f != "" && slices.Contains(scopes, "groups") {
		at.Groups = groupsClaim(p, f)
	}
	if o := s.orgFor(ctx, orgID, p.user.ID); o != nil {
		at.OrgID, at.OrgSlug, at.OrgName, at.OrgRoles = o.ID, o.Slug, o.Name, o.Roles
	}
	if res != nil {
		at.Extra = s.mappedClaims(ctx, p, res.Claims, scopes, config.TokenAccess)
	} else {
		at.Extra = s.mappedClaims(ctx, p, cl.mappers(), scopes, config.TokenAccess)
	}
}

// orgMode is the client's organization setting: required, optional or "".
func (c *client) orgMode() string {
	if c.Config == nil {
		return ""
	}
	return c.Config.Organization
}

// claimsSupported are the claims discovery lists: the standard ones, the authorization
// claims the realm's configuration can issue, and the mapped claims of its clients.
func (s *Server) claimsSupported() []string {
	out := []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "email", "email_verified", "name", "picture", "locale", "roles", "resource_access"}
	add := func(names ...string) {
		for _, n := range names {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	if slices.Contains(s.cfg().AllScopes(), "groups") {
		add("groups")
	}
	if s.cfg().Organizations.Enabled {
		add("org_id", "org_slug", "org_name", "org_roles")
	}
	if s.cfg().ACREnabled() {
		add("acr", "amr")
	}
	for _, cl := range s.cfg().Clients {
		for _, m := range cl.Claims {
			add(m.Claim)
		}
	}
	return out
}
