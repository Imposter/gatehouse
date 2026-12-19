package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The authorization model: groups, roles (realm, client and resource roles, composite
// roles), custom user attributes, claim mappers and organizations.

// GroupNameRe is what a group's name looks like. Names are unique in a realm (nesting
// doesn't qualify them), so rules name a group without its path.
var GroupNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// MaxGroupDepth is how deeply groups nest: a top-level group is at depth 1.
const MaxGroupDepth = 8

// Group is a group defined in the config: its members are the users its rule matches.
// Groups kept in the database (admin API, CLI) have members added by hand; the two kinds
// share one namespace.
type Group struct {
	// Group name: The group's name, which rules, roles and the groups claim use. Letters,
	// digits and _ . - (up to 64), unique in the realm: nesting doesn't qualify it.
	Name string `yaml:"name" example:"staff" docs:"configuration.md#groups"`
	// Description: A short note on who the group is for, shown in the admin console. Up to
	// 512 characters.
	Description string `yaml:"description" example:"Everyone at Example"`
	// Parent group: Another configured group to nest this one under: its members are members
	// of the parent too. Groups nest at most 8 deep; empty is a top-level group.
	Parent string `yaml:"parent" docs:"configuration.md#groups"`
	// Members: The access rule that says who is in the group: emails, domains, subjects or
	// any_user. It can't name other groups: nest the group under a parent instead.
	Members *Access `yaml:"members" docs:"configuration.md#roles-and-access-rules"`
}

// Role is a role: the users its rule matches have it, as do users it is assigned to in
// the database and users with a role that includes it.
type Role struct {
	Access `yaml:",inline"`
	// Included roles: Other roles in the same set that everyone with this role also has
	// ("admin" includes "editor"). Each must be defined, and roles can't include each other
	// in a cycle.
	Includes []string `yaml:"includes" json:"includes,omitempty" docs:"configuration.md#roles-and-access-rules"`
}

// RoleSet is a set of roles by name: the realm's, a client's or a resource's.
type RoleSet map[string]*Role

var roleNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

// finish normalizes the roles' rules and checks that every included role exists and that
// no role includes itself, directly or through others.
func (rs RoleSet) finish() error {
	for _, name := range rs.names() {
		r, err := finishRole(name, rs[name])
		if err != nil {
			return err
		}
		rs[name] = r
	}
	return rs.checkIncludes()
}

func (rs RoleSet) names() []string {
	names := make([]string, 0, len(rs))
	for name := range rs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// finishRole checks one role's name and normalizes its rule (nil is a role without one).
func finishRole(name string, r *Role) (*Role, error) {
	if !roleNameRe.MatchString(name) {
		return nil, fmt.Errorf("role %q: use letters, digits and _ . : - (up to 64)", name)
	}
	if r == nil {
		r = &Role{}
	}
	if err := r.Access.normalize(); err != nil {
		return nil, fmt.Errorf("role %s: %w", name, err)
	}
	return r, nil
}

// checkIncludes checks that every included role exists and that no role includes itself,
// directly or through others. It changes nothing.
func (rs RoleSet) checkIncludes() error {
	names := rs.names()
	for _, name := range names {
		for _, inc := range rs[name].Includes {
			if _, ok := rs[inc]; !ok {
				return fmt.Errorf("role %s: includes %q, which is not defined", name, inc)
			}
		}
	}
	// Depth-first, with the path so far: meeting a role already on the path is a cycle.
	state := map[string]int{} // 1 visiting, 2 done
	var visit func(name string, path []string) error
	visit = func(name string, path []string) error {
		switch state[name] {
		case 1:
			return fmt.Errorf("roles include each other in a cycle: %s", strings.Join(append(path, name), " -> "))
		case 2:
			return nil
		}
		state[name] = 1
		for _, inc := range rs[name].Includes {
			if err := visit(inc, append(path, name)); err != nil {
				return err
			}
		}
		state[name] = 2
		return nil
	}
	for _, name := range names {
		if err := visit(name, nil); err != nil {
			return err
		}
	}
	return nil
}

// Granted returns the roles a subject has: those whose rule matches it or that are
// assigned to it, and every role those include. Sorted; never nil.
func (rs RoleSet) Granted(sub *Subject, assigned []string) []string {
	have := map[string]bool{}
	var add func(name string)
	add = func(name string) {
		r, ok := rs[name]
		if !ok || have[name] {
			return
		}
		have[name] = true
		for _, inc := range r.Includes {
			add(inc)
		}
	}
	for name, r := range rs {
		if r != nil && !r.Access.empty() && r.Access.Allows(sub) {
			add(name)
		}
	}
	for _, name := range assigned {
		add(name)
	}
	out := make([]string, 0, len(have))
	for name := range have {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// Has reports whether the set defines a role.
func (rs RoleSet) Has(name string) bool { _, ok := rs[name]; return ok }

// ---- groups --------------------------------------------------------------------------------

func (c *Config) finishGroups() error {
	byName := map[string]*Group{}
	for _, g := range c.Groups {
		if g == nil || !GroupNameRe.MatchString(g.Name) {
			return errors.New("groups: each group needs a name (letters, digits and _ . -, up to 64)")
		}
		if _, dup := byName[g.Name]; dup {
			return fmt.Errorf("groups: duplicate group %q", g.Name)
		}
		if len(g.Description) > 512 {
			return fmt.Errorf("group %s: description is longer than 512 characters", g.Name)
		}
		byName[g.Name] = g
		if g.Members != nil {
			if len(g.Members.Groups) > 0 {
				return fmt.Errorf("group %s: members can't name groups (nest the group under a parent instead)", g.Name)
			}
			if err := g.Members.normalize(); err != nil {
				return fmt.Errorf("group %s: %w", g.Name, err)
			}
		}
	}
	for _, g := range c.Groups {
		if g.Parent != "" && byName[g.Parent] == nil {
			return fmt.Errorf("group %s: parent %q is not a configured group", g.Name, g.Parent)
		}
		depth, seen := 0, map[string]bool{}
		for x := g; x != nil; x = byName[x.Parent] {
			if seen[x.Name] {
				return fmt.Errorf("group %s: its parents form a cycle", g.Name)
			}
			seen[x.Name] = true
			if depth++; depth > MaxGroupDepth {
				return fmt.Errorf("group %s: groups nest at most %d deep", g.Name, MaxGroupDepth)
			}
			if x.Parent == "" {
				break
			}
		}
	}
	c.groups = byName
	return nil
}

// ConfigGroup returns the configured group with this name, or nil.
func (c *Config) ConfigGroup(name string) *Group { return c.groups[name] }

// ---- custom user attributes ------------------------------------------------------------

// Attribute types.
const (
	AttrString     = "string"
	AttrBool       = "bool"
	AttrInt        = "int"
	AttrStringList = "string_list"
)

// Attribute is a custom user attribute: its values are kept per user, set by admins (admin
// API, CLI) and, when UserEditable, by the user on the account page and the sign-up form.
type Attribute struct {
	// Attribute name: The key the attribute's values are kept under, which claim mappers
	// and the admin API use. Lowercase letters, digits and _, starting with a letter.
	Name string `yaml:"name" example:"department" docs:"configuration.md#custom-user-attributes"`
	// Value type: What kind of value the attribute holds: string, bool, int or string_list
	// (a list of strings).
	Type string `yaml:"type" default:"string"`
	// Display label: What the account page and the sign-up form call the attribute. Empty
	// means its name.
	Label string `yaml:"label" example:"Department"`
	// Description: A line of help shown with the attribute on the account page and the
	// sign-up form.
	Description string `yaml:"description" example:"As in the staff directory"`
	// Editable by users: Shows the attribute on the account page, where users can change
	// their own value. Off means only admins set it (admin API, CLI).
	UserEditable bool `yaml:"user_editable"`
	// Required at sign-up: Asks for the attribute on the sign-up form and refuses a sign-up
	// without it. Needs user_editable.
	RequiredAtSignup bool `yaml:"required_at_signup"`
	// Format pattern: A regular expression (RE2 syntax) each string, or each list item, must
	// match in full. Only for string and string_list attributes; empty allows any value.
	Pattern string `yaml:"pattern" example:"[a-z]+" advanced:"true"`
	// Maximum length: The longest a string, or each list item, may be.
	MaxLength int `yaml:"max_length" default:"256" min:"1" max:"4096" unit:"characters" advanced:"true"`
	// Maximum items: The most items a string_list attribute may hold.
	MaxItems int `yaml:"max_items" default:"20" min:"1" max:"100" unit:"items" advanced:"true"`

	pattern *regexp.Regexp
}

var attrNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func (c *Config) finishAttributes() error {
	seen := map[string]bool{}
	for _, a := range c.Attributes {
		if a == nil || !attrNameRe.MatchString(a.Name) {
			return errors.New("attributes: each attribute needs a name (lowercase letters, digits and _, starting with a letter)")
		}
		if seen[a.Name] {
			return fmt.Errorf("attributes: duplicate attribute %q", a.Name)
		}
		seen[a.Name] = true
		def(&a.Type, AttrString)
		switch a.Type {
		case AttrString, AttrBool, AttrInt, AttrStringList:
		default:
			return fmt.Errorf("attribute %s: type must be string, bool, int or string_list", a.Name)
		}
		def(&a.Label, a.Name)
		def(&a.MaxLength, 256)
		def(&a.MaxItems, 20)
		if a.MaxLength < 1 || a.MaxLength > 4096 || a.MaxItems < 1 || a.MaxItems > 100 {
			return fmt.Errorf("attribute %s: max_length is 1 to 4096 and max_items 1 to 100", a.Name)
		}
		if a.RequiredAtSignup && !a.UserEditable {
			return fmt.Errorf("attribute %s: required_at_signup needs user_editable", a.Name)
		}
		if a.Pattern != "" {
			if a.Type == AttrBool || a.Type == AttrInt {
				return fmt.Errorf("attribute %s: pattern is for string and string_list attributes", a.Name)
			}
			re, err := regexp.Compile(`^(?:` + a.Pattern + `)$`)
			if err != nil {
				return fmt.Errorf("attribute %s: pattern: %w", a.Name, err)
			}
			a.pattern = re
		}
	}
	return nil
}

// Attribute returns the attribute with this name, or nil.
func (c *Config) Attribute(name string) *Attribute {
	for _, a := range c.Attributes {
		if a.Name == name {
			return a
		}
	}
	return nil
}

// ParseValue checks a value of the attribute, as JSON, and returns it in canonical form.
// A string is trimmed; an empty string or list is reported as empty (the value is removed).
func (a *Attribute) ParseValue(raw json.RawMessage) (canonical json.RawMessage, empty bool, err error) {
	bad := func(why string) (json.RawMessage, bool, error) {
		return nil, false, fmt.Errorf("attribute %s: %s", a.Name, why)
	}
	checkString := func(v string) error {
		if len([]rune(v)) > a.MaxLength {
			return fmt.Errorf("attribute %s: longer than %d characters", a.Name, a.MaxLength)
		}
		if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fmt.Errorf("attribute %s: control characters are not allowed", a.Name)
		}
		if a.pattern != nil && !a.pattern.MatchString(v) {
			return fmt.Errorf("attribute %s: doesn't match the required format", a.Name)
		}
		return nil
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true, nil
	}
	var out any
	switch a.Type {
	case AttrString:
		var v string
		if json.Unmarshal(raw, &v) != nil {
			return bad("must be a string")
		}
		if v = strings.TrimSpace(v); v == "" {
			return nil, true, nil
		}
		if err := checkString(v); err != nil {
			return nil, false, err
		}
		out = v
	case AttrBool:
		var v bool
		if json.Unmarshal(raw, &v) != nil {
			return bad("must be true or false")
		}
		out = v
	case AttrInt:
		var v int64
		if json.Unmarshal(raw, &v) != nil {
			return bad("must be a whole number")
		}
		out = v
	case AttrStringList:
		var v []string
		if json.Unmarshal(raw, &v) != nil {
			return bad("must be a list of strings")
		}
		list := []string{}
		for _, x := range v {
			if x = strings.TrimSpace(x); x == "" || slices.Contains(list, x) {
				continue
			}
			if err := checkString(x); err != nil {
				return nil, false, err
			}
			list = append(list, x)
		}
		if len(list) == 0 {
			return nil, true, nil
		}
		if len(list) > a.MaxItems {
			return bad(fmt.Sprintf("at most %d items", a.MaxItems))
		}
		out = list
	}
	b, _ := json.Marshal(out)
	return b, false, nil
}

// ---- claim mappers ---------------------------------------------------------------------

// Token kinds a claim mapper adds its claim to.
const (
	TokenID       = "id_token"
	TokenAccess   = "access_token"
	TokenUserinfo = "userinfo"
)

// ClaimMapper adds one claim to a client's tokens (or a resource's access tokens): a user
// attribute, the user's groups, a claim the upstream provider sent at the last sign-in, or
// a constant. Exactly one of Attribute, Groups, UpstreamClaim and Value is set.
type ClaimMapper struct {
	// Claim name: The name of the claim to add to the tokens. Letters, digits and _ . : -;
	// claims Gatehouse sets itself (sub, email, roles and the like) can't be mapped.
	Claim string `yaml:"claim" json:"claim,omitempty" example:"department" docs:"configuration.md#claim-mappers"`
	// User attribute: The custom user attribute whose value the claim carries. Set exactly
	// one of attribute, groups, upstream_claim and value.
	Attribute string `yaml:"attribute" json:"attribute,omitempty" example:"department"`
	// Groups: Makes the claim the user's groups: `names` (every group they are in, inherited
	// ones too) or `paths` (the groups they are a member of, as /parent/child).
	Groups string `yaml:"groups" json:"groups,omitempty"`
	// Upstream claim: A claim the identity provider sent at the user's latest sign-in
	// through it (from the ID token, or a plain OAuth 2.0 provider's user info).
	UpstreamClaim string `yaml:"upstream_claim" json:"upstream_claim,omitempty" example:"hd"`
	// Upstream: The ID of the one upstream whose upstream_claim to read. Empty means any
	// upstream the user signed in through. Only with upstream_claim.
	Upstream string `yaml:"upstream" json:"upstream,omitempty" example:"google"`
	// Constant value: A fixed value for the claim: a string, number, boolean or list of
	// strings.
	Value any `yaml:"value" json:"value,omitempty"`
	// Only with scope: Adds the claim only to tokens with this scope granted. List the scope
	// in the client's (or resource's) scopes so it can be asked for; empty means always.
	Scope string `yaml:"scope" json:"scope,omitempty" example:"hr" advanced:"true"`
	// Tokens: Where the claim goes: id_token, access_token and userinfo. Empty means all
	// three for a client; a resource's claims go in its access tokens only.
	Tokens []string `yaml:"tokens" json:"tokens,omitempty" advanced:"true"`

	constant json.RawMessage
}

// ReservedClaims can't be set by a claim mapper: the registered JWT claims, and the ones
// Gatehouse sets itself.
var ReservedClaims = []string{
	"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "cnf", "act", "may_act", "client_id", "scope", "azp",
	"nonce", "at_hash", "c_hash", "s_hash", "auth_time", "sid", "amr", "acr", "typ", "grant_id", "events",
	"email", "email_verified", "name", "picture", "locale", "roles", "groups", "resource_access",
	"org_id", "org_name", "org_slug", "org_roles", "_claim_names", "_claim_sources",
}

var claimNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$`)

// Constant is a constant mapper's value as JSON.
func (m *ClaimMapper) Constant() json.RawMessage { return m.constant }

// In reports whether the claim goes into this kind of token.
func (m *ClaimMapper) In(kind string) bool { return slices.Contains(m.Tokens, kind) }

func (c *Config) finishClaimMappers(list []*ClaimMapper, forResource bool) error {
	seen := map[string]bool{}
	for _, m := range list {
		if m == nil || !claimNameRe.MatchString(m.Claim) {
			return errors.New("claims: each mapper needs a claim name (letters, digits and _ . : -)")
		}
		if slices.Contains(ReservedClaims, strings.ToLower(m.Claim)) {
			return fmt.Errorf("claims: %q is a reserved claim name", m.Claim)
		}
		if seen[m.Claim] {
			return fmt.Errorf("claims: claim %q is mapped twice", m.Claim)
		}
		seen[m.Claim] = true
		n := 0
		for _, set := range []bool{m.Attribute != "", m.Groups != "", m.UpstreamClaim != "", m.Value != nil} {
			if set {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("claim %s: set exactly one of attribute, groups, upstream_claim and value", m.Claim)
		}
		switch {
		case m.Attribute != "":
			if c.Attribute(m.Attribute) == nil {
				return fmt.Errorf("claim %s: attribute %q is not defined", m.Claim, m.Attribute)
			}
		case m.Groups != "":
			if m.Groups != "names" && m.Groups != "paths" {
				return fmt.Errorf("claim %s: groups is names or paths", m.Claim)
			}
		case m.UpstreamClaim != "":
			if !claimNameRe.MatchString(m.UpstreamClaim) {
				return fmt.Errorf("claim %s: upstream_claim %q is not a claim name", m.Claim, m.UpstreamClaim)
			}
			if m.Upstream != "" && c.upstreams[m.Upstream] == nil {
				return fmt.Errorf("claim %s: upstream %q is not configured", m.Claim, m.Upstream)
			}
		default:
			b, err := constantJSON(m.Value)
			if err != nil {
				return fmt.Errorf("claim %s: %w", m.Claim, err)
			}
			m.constant = b
		}
		if m.Upstream != "" && m.UpstreamClaim == "" {
			return fmt.Errorf("claim %s: upstream is for upstream_claim mappers", m.Claim)
		}
		if m.Scope != "" && (strings.ContainsAny(m.Scope, " \t\"\\") || len(m.Scope) > 128) {
			return fmt.Errorf("claim %s: scope %q is not a scope", m.Claim, m.Scope)
		}
		if len(m.Tokens) == 0 {
			if forResource {
				m.Tokens = []string{TokenAccess}
			} else {
				m.Tokens = []string{TokenID, TokenAccess, TokenUserinfo}
			}
		}
		for _, k := range m.Tokens {
			if k != TokenID && k != TokenAccess && k != TokenUserinfo {
				return fmt.Errorf("claim %s: tokens are id_token, access_token and userinfo", m.Claim)
			}
			if forResource && k != TokenAccess {
				return fmt.Errorf("claim %s: a resource's claims go in its access tokens only", m.Claim)
			}
		}
		if m.UpstreamClaim != "" && !slices.Contains(c.keptUpstreamClaims, m.UpstreamClaim) {
			c.keptUpstreamClaims = append(c.keptUpstreamClaims, m.UpstreamClaim)
		}
	}
	return nil
}

// constantJSON checks a constant mapper's value (from YAML) and returns it as JSON.
func constantJSON(v any) (json.RawMessage, error) {
	switch x := v.(type) {
	case string, bool, int, int64, float64:
	case []any:
		for _, item := range x {
			if _, ok := item.(string); !ok {
				return nil, errors.New("value: a list must hold strings only")
			}
		}
	default:
		return nil, errors.New("value must be a string, number, boolean or list of strings")
	}
	return json.Marshal(v)
}

// KeptUpstreamClaims are the upstream claims some claim mapper uses: at a sign-in through a
// provider, only these are kept (with the sign-in).
func (c *Config) KeptUpstreamClaims() []string { return c.keptUpstreamClaims }

// ---- organizations ---------------------------------------------------------------------

// Organization roles every organization has.
const (
	OrgOwner  = "owner"
	OrgAdmin  = "admin"
	OrgMember = "member"
)

// Organizations are business customers within a realm (B2B): each has members with
// organization roles, invitations, email domains and optionally an upstream its members
// sign in through. They are managed through the admin API and CLI, and by their own
// owners and admins on the account page.
type Organizations struct {
	// Organizations: Turns on organizations, business customers with their own members,
	// roles, invitations and email domains. Clients that sign people in to one need it.
	Enabled bool `yaml:"enabled" docs:"organizations.md"`
	// Custom organization roles: Extra roles members of an organization can have, besides
	// owner, admin and member, which always exist. Letters, digits and _ . : -.
	Roles []string `yaml:"roles" docs:"configuration.md#organizations"`
}

// Organization settings of a client.
const (
	OrgRequired = "required"
	OrgOptional = "optional"
)

func (c *Config) finishOrganizations() error {
	for _, r := range c.Organizations.Roles {
		if !roleNameRe.MatchString(r) || r == OrgOwner || r == OrgAdmin || r == OrgMember {
			return fmt.Errorf("organizations.roles: %q is not a role name (owner, admin and member always exist)", r)
		}
	}
	return nil
}

// OrgRole reports whether name is an organization role: owner, admin, member or a custom one.
func (c *Config) OrgRole(name string) bool {
	return name == OrgOwner || name == OrgAdmin || name == OrgMember || slices.Contains(c.Organizations.Roles, name)
}

// finishAuthz checks the authorization settings of the realm, its clients and resources.
// It runs after clients, resources and upstreams.
func (c *Config) finishAuthz() error {
	if err := c.finishGroups(); err != nil {
		return err
	}
	if c.Roles == nil {
		c.Roles = RoleSet{}
	}
	if err := c.Roles.finish(); err != nil {
		return err
	}
	if err := c.finishAttributes(); err != nil {
		return err
	}
	if err := c.finishOrganizations(); err != nil {
		return err
	}
	for _, r := range c.Resources {
		if err := c.finishResourceAuthz(r); err != nil {
			return err
		}
	}
	for _, cl := range c.Clients {
		if err := c.finishClientAuthz(cl); err != nil {
			return err
		}
	}
	return nil
}

// finishResourceAuthz checks a resource's own roles and claim mappers.
func (c *Config) finishResourceAuthz(r *Resource) error {
	if r.Roles == nil {
		r.Roles = RoleSet{}
	}
	if err := r.Roles.finish(); err != nil {
		return fmt.Errorf("resource %s: %w", r.URL, err)
	}
	if err := c.finishClaimMappers(r.Claims, true); err != nil {
		return fmt.Errorf("resource %s: %w", r.URL, err)
	}
	return nil
}

// finishClientAuthz checks a client's own roles, claim mappers, groups claim and
// organization setting.
func (c *Config) finishClientAuthz(cl *Client) error {
	if cl.Roles == nil {
		cl.Roles = RoleSet{}
	}
	if err := cl.Roles.finish(); err != nil {
		return fmt.Errorf("client %s: %w", cl.ID, err)
	}
	if err := c.finishClaimMappers(cl.Claims, false); err != nil {
		return fmt.Errorf("client %s: %w", cl.ID, err)
	}
	switch cl.GroupsClaim {
	case "", "names", "paths":
	default:
		return fmt.Errorf("client %s: groups_claim is names or paths", cl.ID)
	}
	switch cl.Organization {
	case "":
	case OrgRequired, OrgOptional:
		if !c.Organizations.Enabled {
			return fmt.Errorf("client %s: organization needs organizations.enabled", cl.ID)
		}
		if !cl.AllowsGrant(GrantAuthCode) || cl.AllowsGrant(GrantDeviceCode) || cl.AllowsGrant(GrantCIBA) {
			return fmt.Errorf("client %s: organization is for clients that sign people in with the authorization_code grant only (not the device or CIBA grants)", cl.ID)
		}
	default:
		return fmt.Errorf("client %s: organization is required or optional", cl.ID)
	}
	return nil
}
