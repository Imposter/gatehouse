package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// admin calls the admin API with a JSON body (or none).
func (e *env) admin(method, path string, body any) (int, reply) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.issuer+"/admin/api/v1"+path, r)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return res.StatusCode, readReply(e.t, res)
}

// mustAdmin calls the admin API and fails the test unless it answers with want.
func (e *env) mustAdmin(want int, method, path string, body any) reply {
	e.t.Helper()
	st, out := e.admin(method, path, body)
	if st != want {
		e.t.Fatalf("%s %s: %d %v, want %d", method, path, st, out, want)
	}
	return out
}

// authzClaims are the authorization claims of a token or user info response, mapped
// claims included.
type authzClaims struct {
	Subject        string                   `json:"sub"`
	Roles          []string                 `json:"roles"`
	Groups         []string                 `json:"groups"`
	ResourceAccess map[string]audienceRoles `json:"resource_access"`
	OrgID          string                   `json:"org_id"`
	OrgSlug        string                   `json:"org_slug"`
	OrgName        string                   `json:"org_name"`
	OrgRoles       []string                 `json:"org_roles"`
	// mapped claims
	Dept      string   `json:"dept"`
	Level     int      `json:"level"`
	Tier      string   `json:"tier"`
	TeamPaths []string `json:"team_paths"`
	IdPName   string   `json:"idp_name"`
	APIDept   string   `json:"api_dept"`
}

func claimsOf(t *testing.T, tok string) (c authzClaims) {
	t.Helper()
	jwtPayload(t, tok, &c)
	return c
}

func joined(v []string) string { return strings.Join(v, " ") }

// denied reports whether the authorization request ended in access_denied.
func denied(u *url.URL) bool { return u.Query().Get("error") == "access_denied" }

const authzYAML = `
groups:
  - {name: staff, description: Everyone at Example, members: {domains: [example.com]}}
attributes:
  - {name: dept, label: Department, user_editable: true, pattern: "[a-z]+"}
  - {name: level, type: int}
`

const authzRoles = `roles+:
  editor: {groups: [eng], includes: [viewer]}
  viewer: {}
  support: {}
`

const authzClients = `clients+:
  - client_id: grp
    name: Groups App
    redirect_uris: [https://grp.example.com/cb]
    access: {groups: [eng]}
    first_party: true
    scopes: [tier]
    groups_claim: names
    roles:
      deployer: {groups: [ops]}
      reader: {}
    claims:
      - {claim: dept, attribute: dept}
      - {claim: level, attribute: level, tokens: [access_token]}
      - {claim: tier, value: gold, scope: tier}
      - {claim: team_paths, groups: paths, tokens: [id_token]}
      - {claim: idp_name, upstream_claim: name}
`

const authzResources = `resources+:
  - url: https://api.example.com
    name: Roles API
    access: {groups: [staff]}
    roles:
      operator: {groups: [ops]}
    claims:
      - {claim: api_dept, attribute: dept}
`

func grpReq(scope string) *authReq {
	return &authReq{clientID: "grp", redirect: "https://grp.example.com/cb", scope: scope}
}

func TestGroupsRolesAndClaimMappers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, authzYAML, authzRoles, authzClients, authzResources)
	b := e.browser()
	alice := idtClaims(t, b.loginTokens(webReq()).IDToken).Subject

	// The client lets the eng group in, and alice isn't in it yet.
	if u := b.follow(e.authorizeURL(grpReq("openid"))); !denied(u) {
		t.Fatalf("not in eng: %s", u)
	}

	// Groups through the admin API: nesting, cycles, the configured group's name.
	e.mustAdmin(201, "POST", "/groups", adminGroupBody{Name: "eng"})
	parent := "eng"
	e.mustAdmin(201, "POST", "/groups", adminGroupBody{Name: "ops", Parent: &parent})
	e.mustAdmin(201, "POST", "/groups", adminGroupBody{Name: "sre", Parent: ptr("ops")})
	if st, out := e.admin("PATCH", "/groups/eng", adminGroupBody{Parent: ptr("sre")}); st != 409 || out.Error != "cycle" {
		t.Errorf("cycle: %d %v", st, out)
	}
	if st, out := e.admin("POST", "/groups", adminGroupBody{Name: "staff"}); st != 409 {
		t.Errorf("configured group's name: %d %v", st, out)
	}
	if st, out := e.admin("POST", "/groups", adminGroupBody{Name: "x", Parent: ptr("staff")}); st/100 != 4 {
		t.Errorf("under a configured group: %d %v", st, out)
	}
	if st, out := e.admin("POST", "/groups", adminGroupBody{Name: "bad/name"}); st != 400 {
		t.Errorf("bad name: %d %v", st, out)
	}
	if st, out := e.admin("DELETE", "/groups/ops", nil); st != 409 || out.Error != "has_children" {
		t.Errorf("delete with children: %d %v", st, out)
	}
	e.mustAdmin(204, "DELETE", "/groups/sre", nil)
	if st, out := e.admin("POST", "/groups/staff/members", adminUserRef{alice}); st/100 != 4 || out.Error != "configured_group" {
		t.Errorf("member of a configured group: %d %v", st, out)
	}
	if st, _ := e.admin("POST", "/groups/ops/members", adminUserRef{"no-such-user"}); st != 404 {
		t.Errorf("unknown user: %d", st)
	}
	e.mustAdmin(204, "POST", "/groups/ops/members", adminUserRef{alice})
	list := as[struct {
		Groups []GroupInfo `json:"groups"`
	}](e.mustAdmin(200, "GET", "/groups", nil))
	var paths []string
	for _, g := range list.Groups {
		paths = append(paths, g.Path+"("+g.Source+")")
	}
	if got := joined(paths); got != "/eng(database) /eng/ops(database) /staff(config)" {
		t.Errorf("groups: %s", got)
	}
	g := as[adminGroup](e.mustAdmin(200, "GET", "/groups/ops", nil))
	if len(g.Members) != 1 || g.Members[0].ID != alice || g.Path != "/eng/ops" {
		t.Errorf("group %+v", g)
	}

	// Roles assigned directly: realm roles, the client's.
	e.mustAdmin(204, "POST", "/users/"+alice+"/roles", adminRoleBody{Role: "support"})
	e.mustAdmin(204, "POST", "/users/"+alice+"/roles", adminRoleBody{Role: "reader", ClientID: "grp"})
	if st, _ := e.admin("POST", "/users/"+alice+"/roles", adminRoleBody{Role: "nope"}); st != 400 {
		t.Errorf("unknown role: %d", st)
	}
	if st, _ := e.admin("POST", "/users/"+alice+"/roles", adminRoleBody{Role: "reader", ClientID: "web"}); st != 400 {
		t.Errorf("role the client doesn't have: %d", st)
	}

	// Attributes, checked against the schema.
	if st, out := e.admin("PATCH", "/users/"+alice+"/attributes", adminAttributes{Attributes{"dept": json.RawMessage(`"ENG"`)}}); st != 400 {
		t.Errorf("bad attribute: %d %v", st, out)
	}
	if st, _ := e.admin("PATCH", "/users/"+alice+"/attributes", adminAttributes{Attributes{"nope": json.RawMessage(`1`)}}); st != 400 {
		t.Errorf("unknown attribute: %d", st)
	}
	attrs := as[adminAttributes](e.mustAdmin(200, "PATCH", "/users/"+alice+"/attributes", adminAttributes{Attributes{"dept": json.RawMessage(`"eng"`), "level": json.RawMessage(`3`)}}))
	if string(attrs.Attributes["dept"]) != `"eng"` || string(attrs.Attributes["level"]) != `3` {
		t.Errorf("attributes %v", attrs)
	}

	access := as[UserAuthz](e.mustAdmin(200, "GET", "/users/"+alice+"/access", nil))
	if joined(access.Groups) != "eng ops staff" || joined(access.Paths) != "/eng/ops /staff" || joined(access.Roles) != "admin editor support viewer" {
		t.Errorf("access %+v", access)
	}

	// The tokens: realm roles (by rule, by group, included, assigned), the client's own
	// roles under its ID, the groups and the mapped claims.
	tok := b.loginTokens(grpReq("openid roles groups tier"))
	idt := claimsOf(t, tok.IDToken)
	if joined(idt.Roles) != "admin editor support viewer" || joined(idt.ResourceAccess["grp"].Roles) != "deployer reader" || len(idt.ResourceAccess) != 1 {
		t.Errorf("id token roles %+v", idt)
	}
	if joined(idt.Groups) != "eng ops staff" || joined(idt.TeamPaths) != "/eng/ops /staff" {
		t.Errorf("id token groups %+v", idt)
	}
	if idt.Dept != "eng" || idt.Tier != "gold" || idt.IdPName != "Alice" || idt.Level != 0 {
		t.Errorf("id token mapped claims %+v", idt)
	}
	at := claimsOf(t, tok.AccessToken)
	if joined(at.Roles) != "admin editor support viewer" || joined(at.ResourceAccess["grp"].Roles) != "deployer reader" ||
		joined(at.Groups) != "eng ops staff" || at.Level != 3 || at.Dept != "eng" || at.TeamPaths != nil {
		t.Errorf("access token %+v", at)
	}
	st, out := fetchJSON(t, e.issuer+"/userinfo", tok.AccessToken)
	ui := as[authzClaims](out)
	if st != 200 || ui.Dept != "eng" || joined(ui.Groups) != "eng ops staff" || ui.Level != 0 || ui.Tier != "gold" {
		t.Errorf("userinfo %d %s", st, out)
	}

	// Without the scopes: no groups, no gated claim, no roles in the ID token; the access
	// token still carries the roles.
	tok = b.loginTokens(grpReq("openid"))
	idt = claimsOf(t, tok.IDToken)
	if idt.Groups != nil || idt.Tier != "" || idt.Roles != nil || idt.ResourceAccess != nil || idt.Dept != "eng" {
		t.Errorf("id token without scopes %+v", idt)
	}
	if at := claimsOf(t, tok.AccessToken); at.Groups != nil || at.ResourceAccess["grp"].Roles == nil {
		t.Errorf("access token without scopes %+v", at)
	}
	// A client that doesn't take groups can't ask for them.
	if u := b.follow(e.authorizeURL(&authReq{clientID: "web", redirect: webRedirect, scope: "openid groups"})); u.Query().Get("error") != "invalid_scope" {
		t.Errorf("groups scope for web: %s", u)
	}

	// A resource's token carries its own roles and claims, not the client's.
	spa := &authReq{clientID: "grp", redirect: "https://grp.example.com/cb", scope: "openid", resource: "https://api.example.com"}
	at = claimsOf(t, b.loginTokens(spa).AccessToken)
	if joined(at.ResourceAccess["https://api.example.com"].Roles) != "operator" || len(at.ResourceAccess) != 1 || at.APIDept != "eng" || at.Dept != "" {
		t.Errorf("resource token %+v", at)
	}

	// Taking the assignment and the membership away takes the roles away.
	e.mustAdmin(204, "DELETE", "/users/"+alice+"/roles/reader?client_id=grp", nil)
	e.mustAdmin(204, "DELETE", "/groups/ops/members/"+alice, nil)
	if st, _ := e.admin("DELETE", "/groups/ops/members/"+alice, nil); st != 404 {
		t.Errorf("removed twice: %d", st)
	}
	if u := b.follow(e.authorizeURL(grpReq("openid"))); !denied(u) {
		t.Errorf("left eng: %s", u)
	}
	access = as[UserAuthz](e.mustAdmin(200, "GET", "/users/"+alice+"/access", nil))
	if joined(access.Roles) != "admin support" || len(access.Assigned) != 1 {
		t.Errorf("access after %+v", access)
	}

	// The admin API needs the admin token.
	for _, p := range []string{"/groups", "/users/" + alice + "/access", "/users/" + alice + "/attributes", "/organizations"} {
		if st, _ := fetchJSON(t, e.issuer+"/admin/api/v1"+p, ""); st != 401 {
			t.Errorf("%s without the token: %d", p, st)
		}
		if st, _ := fetchJSON(t, e.issuer+"/admin/api/v1"+p, "wrong"); st != 401 {
			t.Errorf("%s with a wrong token: %d", p, st)
		}
	}
	if n := e.auditCount("group_member_added", alice); n != 1 {
		t.Errorf("audit group_member_added: %d", n)
	}
}

func ptr[T any](v T) *T { return &v }

func TestAttributesOnAccountAndSignup(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+`
attributes:
  - {name: dept, label: Department, user_editable: true, required_at_signup: true, pattern: "[a-z]+"}
  - {name: tags, type: string_list, user_editable: true, max_items: 2}
  - {name: clearance, type: int}
`)
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	st, ix := b.interaction(id)
	var stage struct {
		SignupAttributes []apiAttribute `json:"signup_attributes"`
	}
	_, raw := b.call("GET", "/api/v1/interactions/"+id, "", nil)
	raw.into(&stage)
	if st != 200 || ix.Stage != "login" || len(stage.SignupAttributes) != 2 || stage.SignupAttributes[0].Label != "Department" || !stage.SignupAttributes[0].Required {
		t.Fatalf("login stage %d %s", st, raw)
	}
	signup := func(attrs Attributes) (int, reply) {
		return b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "pat@example.com", "name": "Pat", "password": strongPW, "attributes": attrs})
	}
	if st, out := signup(nil); st != 400 || out.Error != "attribute_required" {
		t.Errorf("without dept: %d %v", st, out)
	}
	if st, out := signup(Attributes{"dept": json.RawMessage(`"Eng!"`)}); st != 400 {
		t.Errorf("bad dept: %d %v", st, out)
	}
	if st, out := signup(Attributes{"dept": json.RawMessage(`"eng"`), "clearance": json.RawMessage(`5`)}); st != 400 {
		t.Errorf("an attribute users don't edit: %d %v", st, out)
	}
	if st, out := signup(Attributes{"dept": json.RawMessage(`"eng"`)}); st != 200 || out.Stage != "check_email" {
		t.Fatalf("signup: %d %v", st, out)
	}
	tok := linkToken(t, e.mail.waitFor(t, "pat@example.com", "Confirm your email").Body)
	if st, out := b.send("/api/v1/email/verify", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		t.Fatalf("verify %d %v", st, out)
	}
	pat := idtClaims(t, b.passwordLogin("pat@example.com", strongPW).IDToken).Subject

	st, acc := b.account()
	if st != 200 || len(acc.Attributes) != 2 || string(acc.Attributes[0].Value) != `"eng"` || acc.Attributes[1].Value != nil {
		t.Fatalf("account %d %+v", st, acc.Attributes)
	}
	if st, _ := b.call("PATCH", "/api/v1/account/attributes", "", adminAttributes{Attributes{"tags": json.RawMessage(`["a"]`)}}); st != 403 {
		t.Errorf("without CSRF: %d", st)
	}
	if st, out := b.call("PATCH", "/api/v1/account/attributes", acc.CSRF, adminAttributes{Attributes{"clearance": json.RawMessage(`9`)}}); st != 400 {
		t.Errorf("user set clearance: %d %v", st, out)
	}
	if st, out := b.call("PATCH", "/api/v1/account/attributes", acc.CSRF, adminAttributes{Attributes{"tags": json.RawMessage(`["a","b","c"]`)}}); st != 400 {
		t.Errorf("too many tags: %d %v", st, out)
	}
	if st, out := b.call("PATCH", "/api/v1/account/attributes", acc.CSRF, adminAttributes{Attributes{"tags": json.RawMessage(`["x", "y"]`), "dept": json.RawMessage(`null`)}}); st != 204 {
		t.Errorf("update: %d %v", st, out)
	}
	attrs := as[adminAttributes](e.mustAdmin(200, "GET", "/users/"+pat+"/attributes", nil))
	if string(attrs.Attributes["tags"]) != `["x","y"]` || attrs.Attributes["dept"] != nil {
		t.Errorf("stored %v", attrs.Attributes)
	}
	// Admins set any attribute.
	e.mustAdmin(200, "PATCH", "/users/"+pat+"/attributes", adminAttributes{Attributes{"clearance": json.RawMessage(`9`)}})
	if n := e.auditCount("attributes_changed", pat); n != 2 {
		t.Errorf("audit attributes_changed: %d", n)
	}
}

const orgsOn = "organizations: {enabled: true, roles: [billing]}\n"

const orgYAML = orgsOn + `smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
`

const orgClients = `clients+:
  - client_id: b2b
    name: B2B App
    redirect_uris: [https://b2b.example.com/cb]
    access: {any_user: true}
    first_party: true
    organization: required
  - client_id: opt
    name: Optional Org App
    redirect_uris: [https://opt.example.com/cb]
    access: {any_user: true}
    first_party: true
    organization: optional
`

func b2bReq(scope string) *authReq {
	return &authReq{clientID: "b2b", redirect: "https://b2b.example.com/cb", scope: scope}
}

// orgPick follows an authorization request to the organization picker and returns the
// interaction.
func (b *browser) orgPick(a *authReq) (string, interactionView, orgStage) {
	b.e.t.Helper()
	u := b.follow(b.e.authorizeURL(a))
	if u.Path != "/ui/organization" {
		b.e.t.Fatalf("expected the organization picker, got %s", u)
	}
	id := u.Query().Get("i")
	st, out := b.call("GET", "/api/v1/interactions/"+id, "", nil)
	var ix interactionView
	var os orgStage
	out.into(&ix)
	out.into(&os)
	if st != 200 || ix.Stage != "organization" {
		b.e.t.Fatalf("interaction %d %s", st, out)
	}
	return id, ix, os
}

func TestOrganizationsSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, orgYAML, orgClients)
	b := e.browser()
	alice := idtClaims(t, b.loginTokens(webReq()).IDToken).Subject

	// Required, and alice belongs to none.
	if u := b.follow(e.authorizeURL(b2bReq("openid"))); !denied(u) {
		t.Fatalf("no organization: %s", u)
	}
	acme := as[OrgSpec](e.mustAdmin(201, "POST", "/organizations", OrgSpec{Name: "Acme", Slug: "acme", Domains: []string{"Acme.test"}}))
	var acmeOrg, betaOrg struct {
		ID      string   `json:"id"`
		Domains []string `json:"domains"`
	}
	e.mustAdmin(200, "GET", "/organizations/acme", nil).into(&acmeOrg)
	if acme.Slug != "acme" || joined(acmeOrg.Domains) != "acme.test" {
		t.Errorf("org %+v %+v", acme, acmeOrg)
	}
	e.mustAdmin(201, "POST", "/organizations", OrgSpec{Name: "Beta", Slug: "beta"}).into(&betaOrg)
	if st, _ := e.admin("POST", "/organizations", OrgSpec{Name: "Again", Slug: "acme"}); st != 409 {
		t.Errorf("duplicate slug: %d", st)
	}
	if st, _ := e.admin("POST", "/organizations", OrgSpec{Name: "Dup", Slug: "dup", Domains: []string{"acme.test"}}); st != 409 {
		t.Errorf("domain taken: %d", st)
	}
	for _, bad := range []OrgSpec{{Name: "X", Slug: "Not A Slug"}, {Name: "", Slug: "x"}, {Name: "X", Slug: "x", Upstream: "nope"}, {Name: "X", Slug: "x", Domains: []string{"not a domain"}}} {
		if st, _ := e.admin("POST", "/organizations", bad); st != 400 {
			t.Errorf("bad org %+v: %d", bad, st)
		}
	}
	e.mustAdmin(204, "PUT", "/organizations/acme/members/"+alice, apiOrgRoleBody{Role: "owner"})
	if st, _ := e.admin("PUT", "/organizations/acme/members/"+alice, apiOrgRoleBody{Role: "finance"}); st != 400 {
		t.Errorf("unknown org role: %d", st)
	}

	// One organization: chosen without asking.
	tok := b.loginTokens(b2bReq("openid offline_access"))
	idt, at := claimsOf(t, tok.IDToken), claimsOf(t, tok.AccessToken)
	if idt.OrgID != acmeOrg.ID || idt.OrgSlug != "acme" || idt.OrgName != "Acme" || joined(idt.OrgRoles) != "owner" || at.OrgID != acmeOrg.ID || joined(at.OrgRoles) != "owner" {
		t.Errorf("org claims %+v %+v", idt, at)
	}
	if tok.RefreshToken == "" {
		t.Fatal("no refresh token")
	}
	if st, rt := e.refreshTokens("b2b", tok.RefreshToken, ""); st != 200 || claimsOf(t, rt.AccessToken).OrgSlug != "acme" {
		t.Errorf("refresh %d %+v", st, rt)
	} else {
		tok = rt.tokenResponse.toReply()
	}

	// Two: the picker.
	e.mustAdmin(204, "PUT", "/organizations/beta/members/"+alice, apiOrgRoleBody{Role: "member", Roles: []string{"billing"}})
	a := b2bReq("openid")
	id, ix, os := b.orgPick(a)
	if len(os.Organizations) != 2 || ix.User == nil || ix.User.ID != alice {
		t.Errorf("picker %+v", os)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/organization", "", chooseOrgBody{betaOrg.ID}); st != 403 {
		t.Errorf("choose without CSRF: %d", st)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/organization", ix.CSRF, chooseOrgBody{"not-a-member"}); st != 403 {
		t.Errorf("choose another organization: %d", st)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/consent", ix.CSRF, consentBody{"allow", false}); st/100 != 4 {
		t.Errorf("consent before choosing: %d", st)
	}
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/organization", ix.CSRF, chooseOrgBody{betaOrg.ID})
	if st != 200 {
		t.Fatalf("choose: %d %v", st, out)
	}
	tr := b.finish(out, a)
	if c := claimsOf(t, tr.AccessToken); c.OrgSlug != "beta" || joined(c.OrgRoles) != "member billing" {
		t.Errorf("chosen org %+v", c)
	}

	// prompt=none can't show the picker.
	none := b2bReq("openid")
	none.prompt = "none"
	if u := b.follow(e.authorizeURL(none)); u.Query().Get("error") != "account_selection_required" {
		t.Errorf("prompt=none: %s", u)
	}
	// The organization parameter picks one (by slug or ID); not one alice isn't in.
	pick := b2bReq("openid")
	pick.extra = url.Values{"organization": {"acme"}}
	if c := claimsOf(t, b.loginTokens(pick).AccessToken); c.OrgSlug != "acme" {
		t.Errorf("organization=acme: %+v", c)
	}
	e.mustAdmin(201, "POST", "/organizations", OrgSpec{Name: "Gamma", Slug: "gamma"})
	pick = b2bReq("openid")
	pick.extra = url.Values{"organization": {"gamma"}}
	if u := b.follow(e.authorizeURL(pick)); !denied(u) {
		t.Errorf("organization=gamma: %s", u)
	}

	// Optional: no organization unless the scope asks for one.
	opt := &authReq{clientID: "opt", redirect: "https://opt.example.com/cb", scope: "openid"}
	if c := claimsOf(t, b.loginTokens(opt).AccessToken); c.OrgID != "" {
		t.Errorf("optional without the scope: %+v", c)
	}
	opt = &authReq{clientID: "opt", redirect: "https://opt.example.com/cb", scope: "openid organization"}
	b.orgPick(opt)
	// Clients without an organization setting can't ask for the scope.
	if u := b.follow(e.authorizeURL(&authReq{clientID: "web", redirect: webRedirect, scope: "openid organization"})); u.Query().Get("error") != "invalid_scope" {
		t.Errorf("organization scope for web: %s", u)
	}

	// Leaving the organization ends its refresh tokens.
	e.mustAdmin(204, "PUT", "/organizations/acme/members/"+alice, apiOrgRoleBody{Role: "admin"}) // not the last owner check
	if st, out := e.admin("DELETE", "/organizations/beta/members/"+alice, nil); st != 204 {
		t.Fatalf("remove: %d %v", st, out)
	}
	e.mustAdmin(204, "DELETE", "/organizations/acme/members/"+alice, nil)
	if st, _ := e.refreshTokens("b2b", tok.RefreshToken, ""); st != 400 {
		t.Errorf("refresh after leaving: %d", st)
	}
	if e.auditCount("refresh_denied", alice) == 0 {
		t.Error("refresh_denied not audited")
	}
}

type chooseOrgBody struct {
	OrgID string `json:"organization"`
}

func (t tokenResponse) toReply() tokenReply { return tokenReply{tokenResponse: t} }

func TestOrganizationPanelAndInvitations(t *testing.T) {
	t.Parallel()
	e := newEnv(t, orgYAML, orgClients)
	ab := e.browser()
	alice := idtClaims(t, ab.loginTokens(webReq()).IDToken).Subject
	login := func(sub, email, name string) (*browser, string) {
		e.idp.setUser(fakeUser{Sub: sub, Email: email, Name: name, Verified: true})
		nb := e.browser()
		return nb, idtClaims(t, nb.loginTokens(webReq()).IDToken).Subject
	}
	bb, bob := login("bob-sub", "bob@example.com", "Bob")
	cb, carol := login("carol-sub", "carol@example.com", "Carol")
	db, _ := login("dave-sub", "dave@example.com", "Dave")

	var acme struct {
		ID string `json:"id"`
	}
	e.mustAdmin(201, "POST", "/organizations", OrgSpec{Name: "Acme", Slug: "acme"}).into(&acme)
	e.mustAdmin(204, "PUT", "/organizations/acme/members/"+alice, apiOrgRoleBody{Role: "owner"})
	orgPath := "/api/v1/account/organizations/" + acme.ID

	_, acc := ab.account()
	if !acc.Organizations {
		t.Fatal("account page doesn't offer organizations")
	}
	mine := as[apiAccountOrgs](func() reply { _, r := ab.call("GET", "/api/v1/account/organizations", "", nil); return r }())
	if len(mine.Memberships) != 1 || !mine.Memberships[0].Manage || mine.Memberships[0].Role != "owner" || joined(mine.CustomRoles) != "billing" {
		t.Errorf("alice's organizations %+v", mine)
	}

	// Alice invites bob as an admin; the invitation is emailed.
	if st, _ := ab.call("POST", orgPath+"/invitations", "", apiOrgRoleBody{Email: "bob@example.com", Role: "admin"}); st != 403 {
		t.Errorf("invite without CSRF: %d", st)
	}
	st, out := ab.call("POST", orgPath+"/invitations", acc.CSRF, apiOrgRoleBody{Email: "Bob@Example.com", Role: "admin"})
	inv := as[OrgInvitation](out)
	if st != 201 || inv.Invite.Email != "bob@example.com" || !strings.HasSuffix(inv.Link, "/account") {
		t.Fatalf("invite %d %v", st, out)
	}
	if m := e.mail.waitFor(t, "bob@example.com", "invited to join Acme"); !strings.Contains(m.Body, "/account") {
		t.Errorf("invitation mail %q", m.Body)
	}

	// Bob sees it on his account page and accepts it.
	_, bacc := bb.account()
	_, r := bb.call("GET", "/api/v1/account/organizations", "", nil)
	bobs := as[apiAccountOrgs](r)
	if len(bobs.Invitations) != 1 || bobs.Invitations[0].Org.Name != "Acme" || bobs.Invitations[0].Role != "admin" {
		t.Fatalf("bob's invitations %+v", bobs)
	}
	// Not carol's to accept.
	_, cacc := cb.account()
	if st, _ := cb.call("POST", "/api/v1/account/invitations/"+inv.Invite.ID+"/accept", cacc.CSRF, nil); st != 404 {
		t.Errorf("carol accepted bob's invitation: %d", st)
	}
	if st, out := bb.call("POST", "/api/v1/account/invitations/"+inv.Invite.ID+"/accept", bacc.CSRF, nil); st != 204 {
		t.Fatalf("accept %d %v", st, out)
	}
	if st, _ := bb.call("POST", "/api/v1/account/invitations/"+inv.Invite.ID+"/accept", bacc.CSRF, nil); st != 404 {
		t.Errorf("accepted twice: %d", st)
	}

	// Bob, an admin: invites members, not owners, and doesn't change the owner.
	if st, _ := bb.call("POST", orgPath+"/invitations", bacc.CSRF, apiOrgRoleBody{Email: "carol@example.com", Role: "owner"}); st != 403 {
		t.Errorf("admin invited an owner: %d", st)
	}
	if st, _ := bb.call("PUT", orgPath+"/members/"+alice, bacc.CSRF, apiOrgRoleBody{Role: "member"}); st != 403 {
		t.Errorf("admin demoted the owner: %d", st)
	}
	st, out = bb.call("POST", orgPath+"/invitations", bacc.CSRF, apiOrgRoleBody{Email: "carol@example.com", Role: "member", Roles: []string{"billing"}})
	cinv := as[OrgInvitation](out)
	if st != 201 {
		t.Fatalf("admin invite %d %v", st, out)
	}
	// Carol declines, is invited again, and accepts.
	if st, _ := cb.call("DELETE", "/api/v1/account/invitations/"+cinv.Invite.ID, cacc.CSRF, nil); st != 204 {
		t.Errorf("decline: %d", st)
	}
	_, out = bb.call("POST", orgPath+"/invitations", bacc.CSRF, apiOrgRoleBody{Email: "carol@example.com", Role: "member", Roles: []string{"billing"}})
	cinv = as[OrgInvitation](out)
	if st, _ := cb.call("POST", "/api/v1/account/invitations/"+cinv.Invite.ID+"/accept", cacc.CSRF, nil); st != 204 {
		t.Fatalf("carol accept: %d", st)
	}

	// The panel: owners and admins see it; members don't; others don't know it exists.
	st, out = bb.call("GET", orgPath, "", nil)
	panel := as[apiOrgPanel](out)
	if st != 200 || len(panel.Members) != 3 {
		t.Errorf("panel %d %v", st, out)
	}
	if st, _ := cb.call("GET", orgPath, "", nil); st != 403 {
		t.Errorf("member saw the panel: %d", st)
	}
	if st, _ := db.call("GET", orgPath, "", nil); st != 404 {
		t.Errorf("outsider saw the panel: %d", st)
	}
	if st, _ := cb.call("DELETE", orgPath+"/members/"+bob, cacc.CSRF, nil); st != 403 {
		t.Errorf("member removed an admin: %d", st)
	}
	// Members are added by invitation only.
	if st, _ := bb.call("PUT", orgPath+"/members/no-such-user", bacc.CSRF, apiOrgRoleBody{Role: "member"}); st != 404 {
		t.Errorf("set a non-member: %d", st)
	}
	if st, out := bb.call("PUT", orgPath+"/members/"+carol, bacc.CSRF, apiOrgRoleBody{Role: "admin"}); st != 204 {
		t.Errorf("admin promoted carol: %d %v", st, out)
	}
	// Alice is the only owner: she can't leave or be demoted.
	_, acc = ab.account()
	if st, out := ab.call("DELETE", orgPath+"/members/"+alice, acc.CSRF, nil); st != 409 || out.Error != "last_owner" {
		t.Errorf("last owner left: %d %v", st, out)
	}
	if st, out := e.admin("PUT", "/organizations/acme/members/"+alice, apiOrgRoleBody{Role: "member"}); st != 409 {
		t.Errorf("last owner demoted: %d %v", st, out)
	}
	// Carol leaves.
	if st, _ := cb.call("DELETE", orgPath+"/members/"+carol, cacc.CSRF, nil); st != 204 {
		t.Errorf("carol left: %d", st)
	}
	// Revoked invitations can't be accepted.
	_, out = ab.call("POST", orgPath+"/invitations", acc.CSRF, apiOrgRoleBody{Email: "dave@example.com", Role: "member"})
	dinv := as[OrgInvitation](out)
	if st, _ := ab.call("DELETE", orgPath+"/invitations/"+dinv.Invite.ID, acc.CSRF, nil); st != 204 {
		t.Errorf("revoke: %d", st)
	}
	_, dacc := db.account()
	if st, _ := db.call("POST", "/api/v1/account/invitations/"+dinv.Invite.ID+"/accept", dacc.CSRF, nil); st != 404 {
		t.Errorf("accepted a revoked invitation: %d", st)
	}
	for _, ev := range []string{"org_invited", "org_invitation_accepted", "org_invitation_declined", "org_invitation_revoked", "org_member_set", "org_member_removed"} {
		if evs, _ := e.store.AuditEvents(e.ctx(), ev, 100); len(evs) == 0 {
			t.Errorf("no %s audit event", ev)
		}
	}
	got := as[adminOrg](e.mustAdmin(200, "GET", "/organizations/acme", nil))
	var names []string
	for _, m := range got.Members {
		names = append(names, m.User.Email+":"+m.Role)
	}
	slices.Sort(names)
	if joined(names) != "alice@example.com:owner bob@example.com:admin" {
		t.Errorf("members %v", names)
	}
}

func TestOrganizationHomeRealm(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, orgsOn, orgClients)
	e.mustAdmin(201, "POST", "/organizations", OrgSpec{Name: "Acme", Slug: "acme", Domains: []string{"acme.test"}, Upstream: "test"})
	b := e.browser()

	// An address at the organization's domain goes to its provider, password or not.
	id, csrf := b.loginPage(webReq())
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "Pat@ACME.test", "password": "whatever"})
	if st != 200 || !strings.Contains(out.Redirect, "/login/test?interaction=") {
		t.Errorf("password at acme.test: %d %v", st, out)
	}
	id, csrf = b.loginPage(webReq())
	st, out = b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "pat@acme.test", "password": strongPW})
	if st != 200 || !strings.Contains(out.Redirect, "/login/test?interaction=") {
		t.Errorf("signup at acme.test: %d %v", st, out)
	}
	// Other addresses sign in as usual.
	id, csrf = b.loginPage(webReq())
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "pat@example.com", "password": "whatever"}); st == 200 && out.Redirect != "" {
		t.Errorf("password elsewhere: %d %v", st, out)
	}

	// A member who signed in some other way signs in again at the organization's provider.
	pb := e.browser()
	pat := idtClaims(t, pb.signup("pat@example.com").IDToken).Subject
	e.mustAdmin(204, "PUT", "/organizations/acme/members/"+pat, apiOrgRoleBody{Role: "member"})
	res := pb.get(e.authorizeURL(b2bReq("openid")))
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "/login/test?interaction=") {
		t.Errorf("member signed in by password: %d %s", res.StatusCode, loc)
	}
}
