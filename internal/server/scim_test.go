package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/password"
)

// Fake SCIM bearer tokens (sha256 hashes in the config below).
const (
	entraToken = "scim-test-token-entra-not-a-secret"
	oktaToken  = "scim-test-token-okta-not-a-secret"
)

func scimEnv(t *testing.T, extra string) *env {
	t.Helper()
	return newEnv(t, `
attributes:
  - {name: department}
  - {name: employee_id}
scim:
  clients:
    - {id: entra, token_hash: `+config.HashSecret(entraToken)+`}
    - {id: okta, token_hash: `+config.HashSecret(oktaToken)+`}
  attributes:
    department: urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department
    employee_id: URN:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber
`+extra)
}

// scimCall sends a SCIM request with a client's token; body is JSON text (as the
// providers send it) or nil.
func (e *env) scimCall(token, method, path, body string) (int, http.Header, []byte) {
	e.t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, e.issuer+"/scim/v2"+path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/scim+json; charset=utf-8")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if ct := res.Header.Get("Content-Type"); len(raw) > 0 && ct != scimMediaType {
		e.t.Errorf("%s %s: content type %q", method, path, ct)
	}
	return res.StatusCode, res.Header, raw
}

// scim sends a request and decodes the answer into T, failing unless the status is want.
func scim[T any](e *env, want int, token, method, path, body string) T {
	e.t.Helper()
	st, _, raw := e.scimCall(token, method, path, body)
	if st != want {
		e.t.Fatalf("%s %s: %d (want %d) %s", method, path, st, want, raw)
	}
	var v T
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &v); err != nil {
			e.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return v
}

func scimFails(e *env, token, method, path, body string, status int, scimType string) {
	e.t.Helper()
	st, _, raw := e.scimCall(token, method, path, body)
	var er scimErrorBody
	json.Unmarshal(raw, &er)
	if st != status || er.SCIMType != scimType || er.Status != strconv.Itoa(status) || !slices.Contains(er.Schemas, scimErrorSchema) {
		e.t.Errorf("%s %s: %d %s (want %d %q)", method, path, st, raw, status, scimType)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func q(filter string) string { return url.QueryEscape(filter) }

func TestSCIMEntraUsers(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "")

	// Entra ID first looks the user up by its matching attribute.
	l := scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users?filter="+q(`userName eq "Test_User_ab6490ee@contoso.com"`), "")
	if l.TotalResults != 0 || len(l.Resources) != 0 || !slices.Contains(l.Schemas, scimListSchema) {
		t.Fatalf("lookup %+v", l)
	}
	// Then creates it (the shape of Entra ID's provisioning requests).
	created := scim[scimUser](e, 201, entraToken, "POST", "/Users", `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
		"externalId": "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
		"userName": "Test_User_ab6490ee@contoso.com",
		"active": true,
		"displayName": "Test User",
		"emails": [{"primary": true, "type": "work", "value": "Test_User_fd0ea19b@contoso.com"}],
		"meta": {"resourceType": "User"},
		"name": {"formatted": "Test User", "familyName": "User", "givenName": "Test"},
		"title": "Engineer",
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"employeeNumber": "E-1001", "department": "R&D", "manager": {"value": "boss-id"}}
	}`)
	if created.ID == "" || created.UserName != "Test_User_ab6490ee@contoso.com" || created.ExternalID != "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef" ||
		created.Active == nil || !*created.Active || created.Meta == nil || created.Meta.Location != e.issuer+"/scim/v2/Users/"+created.ID {
		t.Fatalf("created %+v", created)
	}
	if len(created.Emails) != 1 || created.Emails[0].Value != "test_user_fd0ea19b@contoso.com" {
		t.Errorf("emails %+v", created.Emails)
	}
	if created.Enterprise == nil || created.Enterprise.Department != "R&D" || created.Enterprise.EmployeeNumber != "E-1001" {
		t.Errorf("enterprise attributes %+v", created.Enterprise)
	}
	id := created.ID

	// It is a Gatehouse account, with the attributes mapped.
	u, err := e.store.User(e.ctx(), id)
	if err != nil || u.Email != "test_user_fd0ea19b@contoso.com" || u.Name != "Test User" || u.Disabled || u.EmailVerified {
		t.Fatalf("user %+v %v", u, err)
	}
	attrs, _ := e.gh.UserAttributes(e.ctx(), id)
	if string(attrs["department"]) != `"R\u0026D"` && string(attrs["department"]) != `"R&D"` {
		t.Errorf("attributes %s", attrs["department"])
	}

	// Found by the filter now, case-insensitively (userName is caseExact false).
	l = scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users?filter="+q(`userName eq "test_user_AB6490EE@contoso.com"`), "")
	if l.TotalResults != 1 || l.Resources[0].ID != id {
		t.Fatalf("lookup after create %+v", l)
	}
	// A second create of the same userName is a uniqueness error.
	scimFails(e, entraToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"TEST_USER_ab6490ee@contoso.com"}`, 409, "uniqueness")

	// Entra ID's PATCH: capitalized ops, string booleans, filtered paths, the extension's
	// attributes by URN, manager as a bare ID.
	patched := scim[scimUser](e, 200, entraToken, "PATCH", "/Users/"+id, `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [
			{"op": "Replace", "path": "displayName", "value": "Tess User"},
			{"op": "Add", "path": "emails[type eq \"work\"].value", "value": "Tess.User@contoso.com"},
			{"op": "Replace", "path": "name.givenName", "value": "Tess"},
			{"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "Platform"},
			{"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager", "value": "other-boss"},
			{"op": "Add", "path": "phoneNumbers[type eq \"work\"].value", "value": "+1 555 0100"},
			{"op": "Replace", "path": "active", "value": "False"}
		]
	}`)
	if patched.DisplayName != "Tess User" || patched.Name.GivenName != "Tess" || bool(*patched.Active) || patched.Enterprise.Department != "Platform" {
		t.Errorf("patched %+v %+v", patched, patched.Enterprise)
	}
	if u, _ := e.store.User(e.ctx(), id); u.Email != "tess.user@contoso.com" || u.Name != "Tess User" || !u.Disabled {
		t.Errorf("after the patch %+v", u)
	}
	attrs, _ = e.gh.UserAttributes(e.ctx(), id)
	if string(attrs["department"]) != `"Platform"` || string(attrs["employee_id"]) != `"E-1001"` {
		t.Errorf("attributes after the patch %s", attrs)
	}
	// The newer form: no path, an object value, a boolean.
	scim[scimUser](e, 200, entraToken, "PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"replace","value":{"active":true,"name.familyName":"Userson","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber":"E-2002"}}]}`)
	got := scim[scimUser](e, 200, entraToken, "GET", "/Users/"+id, "")
	if !bool(*got.Active) || got.Name.FamilyName != "Userson" || got.Enterprise.EmployeeNumber != "E-2002" {
		t.Errorf("after the path-less patch %+v", got)
	}
	// Removing a mapped attribute removes the Gatehouse attribute.
	scim[scimUser](e, 200, entraToken, "PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Remove","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department"}]}`)
	attrs, _ = e.gh.UserAttributes(e.ctx(), id)
	if _, ok := attrs["department"]; ok {
		t.Errorf("department not removed: %s", attrs)
	}

	// Disabling ends the account's sign-ins; it is audited by scim, as the client.
	evs, _ := e.store.AuditEvents(e.ctx(), "user_disabled", 10)
	if len(evs) != 1 || !strings.Contains(string(must(json.Marshal(evs[0].Detail))), `"scim_client":"entra"`) {
		t.Errorf("user_disabled events %+v", evs)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "user_enabled", 10); len(evs) != 1 {
		t.Errorf("user_enabled events %d", len(evs))
	}

	// Errors are SCIM errors.
	scimFails(e, entraToken, "GET", "/Users?filter="+q(`userName eq`), "", 400, "invalidFilter")
	scimFails(e, entraToken, "GET", "/Users/no-such-user", "", 404, "")
	scimFails(e, entraToken, "PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"maybe"}]}`, 400, "invalidValue")
	scimFails(e, entraToken, "PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"move","path":"active","value":true}]}`, 400, "invalidSyntax")
	scimFails(e, entraToken, "PATCH", "/Users/"+id, `{"Operations":[]}`, 400, "invalidSyntax")
	scimFails(e, entraToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]}`, 400, "invalidValue")
	scimFails(e, entraToken, "POST", "/Users", `{not json`, 400, "invalidSyntax")

	// DELETE (scim.delete: disable): the account is disabled and SCIM forgets it.
	if st, _, raw := e.scimCall(entraToken, "DELETE", "/Users/"+id, ""); st != 204 {
		t.Fatalf("delete %d %s", st, raw)
	}
	if u, err := e.store.User(e.ctx(), id); err != nil || !u.Disabled {
		t.Errorf("after the delete %+v %v", u, err)
	}
	scimFails(e, entraToken, "GET", "/Users/"+id, "", 404, "")
	if l := scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users", ""); l.TotalResults != 0 {
		t.Errorf("listed after the delete %+v", l)
	}

	// The requests are counted by client, resource and status.
	if m := e.scrape(); !strings.Contains(m, `gatehouse_scim_requests_total{client="entra",method="POST",realm="default",resource="Users",status="201"}`) {
		t.Errorf("metrics:\n%s", m)
	}
}

func TestSCIMOktaUsers(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "")

	l := scim[scimList[scimUser]](e, 200, oktaToken, "GET", "/Users?filter="+q(`userName eq "isabelle@example.com"`)+"&startIndex=1&count=100", "")
	if l.TotalResults != 0 || l.StartIndex != 1 {
		t.Fatalf("lookup %+v", l)
	}
	// Okta's create: a password (ignored: Gatehouse takes no passwords from SCIM), an
	// empty groups list, no displayName.
	created := scim[scimUser](e, 201, oktaToken, "POST", "/Users", `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "isabelle@example.com",
		"name": {"givenName": "Isabelle", "familyName": "Ortiz"},
		"emails": [{"primary": true, "value": "isabelle@example.com", "type": "work"}],
		"locale": "en-US",
		"externalId": "00u1abcdEFGH2345",
		"groups": [],
		"password": "1mz050nq",
		"active": true
	}`)
	id := created.ID
	if u, _ := e.store.User(e.ctx(), id); u == nil || u.Name != "Isabelle Ortiz" || u.Email != "isabelle@example.com" {
		t.Errorf("user %+v", u)
	}
	if h, _ := e.store.PasswordHash(e.ctx(), id); h != "" {
		t.Error("the SCIM password was kept")
	}

	// Okta deactivates with a path-less replace.
	scim[scimUser](e, 200, oktaToken, "PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}`)
	if u, _ := e.store.User(e.ctx(), id); !u.Disabled {
		t.Error("not disabled")
	}
	// And updates profiles with PUT: the whole resource.
	put := scim[scimUser](e, 200, oktaToken, "PUT", "/Users/"+id, `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"id": "`+id+`",
		"userName": "isabelle.ortiz@example.com",
		"name": {"givenName": "Isabelle", "familyName": "Ortiz-Lee"},
		"emails": [{"primary": true, "value": "isabelle.ortiz@example.com", "type": "work"}],
		"active": true
	}`)
	if put.UserName != "isabelle.ortiz@example.com" || put.Name.FamilyName != "Ortiz-Lee" || !bool(*put.Active) {
		t.Errorf("put %+v", put)
	}
	if u, _ := e.store.User(e.ctx(), id); u.Disabled || u.Email != "isabelle.ortiz@example.com" || u.Name != "Isabelle Ortiz-Lee" {
		t.Errorf("after the put %+v", u)
	}

	// An account Gatehouse already has (signed up locally) is never adopted.
	if _, err := e.store.CreateLocalUser(e.ctx(), "carol@example.com", "Carol", true); err != nil {
		t.Fatal(err)
	}
	scimFails(e, oktaToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"carol@example.com","emails":[{"value":"carol@example.com","primary":true}]}`, 409, "uniqueness")
	// Nor listed or reachable through SCIM.
	local, _ := e.store.CreateLocalUser(e.ctx(), "dave@example.com", "Dave", true)
	scimFails(e, oktaToken, "GET", "/Users/"+local.ID, "", 404, "")
	scimFails(e, oktaToken, "DELETE", "/Users/"+local.ID, "", 404, "")
	if l := scim[scimList[scimUser]](e, 200, oktaToken, "GET", "/Users", ""); l.TotalResults != 1 {
		t.Errorf("local accounts listed: %+v", l)
	}
}

func TestSCIMFiltersAndPages(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "")
	for _, u := range []struct{ name, ext, display string }{
		{"ann@example.com", "ext-1", "Ann Archer"},
		{"ben@example.com", "ext-2", "Ben Baker"},
		{"bea@example.org", "", "Bea Brown"},
		{"cal@example.com", "ext-4", "Cal Carter"},
		{"cat@example.org", "ext-5", ""},
	} {
		body := must(json.Marshal(scimUser{Schemas: []string{scimUserSchema}, UserName: u.name, ExternalID: u.ext, DisplayName: u.display}))
		scim[scimUser](e, 201, entraToken, "POST", "/Users", string(body))
	}
	names := func(filter string) []string {
		t.Helper()
		l := scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users?filter="+q(filter), "")
		var out []string
		for _, u := range l.Resources {
			out = append(out, u.UserName)
		}
		slices.Sort(out)
		return out
	}
	for filter, want := range map[string][]string{
		`userName eq "BEN@example.com"`:                        {"ben@example.com"},
		`userName sw "b"`:                                      {"bea@example.org", "ben@example.com"},
		`userName co "example.org"`:                            {"bea@example.org", "cat@example.org"},
		`externalId eq "ext-4"`:                                {"cal@example.com"},
		`externalId eq "EXT-4"`:                                nil, // caseExact
		`externalId pr`:                                        {"ann@example.com", "ben@example.com", "cal@example.com", "cat@example.org"},
		`not (externalId pr)`:                                  {"bea@example.org"},
		`displayName sw "B" and userName co ".org"`:            {"bea@example.org"},
		`displayName eq "Ann Archer" or externalId eq "ext-5"`: {"ann@example.com", "cat@example.org"},
		`emails[value ew "example.com"]`:                       {"ann@example.com", "ben@example.com", "cal@example.com"},
		`emails.value eq "cal@example.com"`:                    {"cal@example.com"},
		`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "ann@example.com"`: {"ann@example.com"},
		`(userName sw "a" or userName sw "c") and not (userName co "org")`:         {"ann@example.com", "cal@example.com"},
	} {
		if got := names(filter); !slices.Equal(got, want) {
			t.Errorf("%s: %v (want %v)", filter, got, want)
		}
	}
	for _, bad := range []string{`userName xx "a"`, `userName eq "a" and`, `(userName pr`, `userName eq "unterminated`, strings.Repeat("(", 40) + `userName pr` + strings.Repeat(")", 40)} {
		scimFails(e, entraToken, "GET", "/Users?filter="+q(bad), "", 400, "invalidFilter")
	}

	// Pages: 1-based startIndex, count up to scim.max_results.
	l := scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users?startIndex=2&count=2", "")
	if l.TotalResults != 5 || l.StartIndex != 2 || l.ItemsPerPage != 2 || len(l.Resources) != 2 {
		t.Errorf("page %+v", l)
	}
	all := scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users", "")
	if all.Resources[1].ID != l.Resources[0].ID {
		t.Error("pages out of order")
	}
	if l := scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users?startIndex=9", ""); l.TotalResults != 5 || len(l.Resources) != 0 {
		t.Errorf("past the end %+v", l)
	}
	if l := scim[scimList[scimUser]](e, 200, entraToken, "GET", "/Users?count=0", ""); l.TotalResults != 5 || len(l.Resources) != 0 {
		t.Errorf("count=0 %+v", l)
	}
	scimFails(e, entraToken, "GET", "/Users?count=lots", "", 400, "invalidValue")
}

func TestSCIMGroups(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "groups:\n  - {name: staff}\n")
	user := func(name string) string {
		return scim[scimUser](e, 201, entraToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"`+name+`"}`).ID
	}
	ann, ben, cal := user("ann@example.com"), user("ben@example.com"), user("cal@example.com")

	// Entra ID: create empty, then add members with PATCH.
	g := scim[scimGroup](e, 201, entraToken, "POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159","displayName":"Sales & Marketing","members":[]}`)
	if g.ID == "" || g.DisplayName != "Sales & Marketing" {
		t.Fatalf("group %+v", g)
	}
	group, err := e.store.ProvisionedGroup(e.ctx(), g.ID)
	if err != nil || group.Group.Name != "Sales-Marketing" {
		t.Fatalf("Gatehouse group %+v %v", group, err)
	}
	scim[scimGroup](e, 200, entraToken, "PATCH", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Add","path":"members","value":[{"value":"`+ann+`"},{"value":"`+ben+`"}]}]}`)
	members := func() []string {
		t.Helper()
		g := scim[scimGroup](e, 200, entraToken, "GET", "/Groups/"+g.ID, "")
		ids := memberIDs(g.Members)
		slices.Sort(ids)
		return ids
	}
	if got, want := members(), sorted(ann, ben); !slices.Equal(got, want) {
		t.Errorf("members %v want %v", got, want)
	}
	// The members are in the Gatehouse group (so in tokens' groups claim).
	if ids, _ := e.store.UserGroupIDs(e.ctx(), ann); !slices.Contains(ids, g.ID) {
		t.Errorf("ann's groups %v", ids)
	}
	// A user shows its groups.
	if u := scim[scimUser](e, 200, entraToken, "GET", "/Users/"+ann, ""); len(u.Groups) != 1 || u.Groups[0].Value != g.ID || u.Groups[0].Display != "Sales & Marketing" {
		t.Errorf("ann's SCIM groups %+v", u.Groups)
	}
	// Entra ID removes members with a value list; lists groups without members.
	scim[scimGroup](e, 200, entraToken, "PATCH", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Remove","path":"members","value":[{"value":"`+ann+`"}]}]}`)
	if got := members(); !slices.Equal(got, []string{ben}) {
		t.Errorf("after the remove %v", got)
	}
	l := scim[scimList[scimGroup]](e, 200, entraToken, "GET", "/Groups?excludedAttributes=members&filter="+q(`displayName eq "Sales & Marketing"`), "")
	if l.TotalResults != 1 || len(l.Resources[0].Members) != 0 {
		t.Errorf("lookup %+v", l)
	}
	// Entra ID's membership check.
	l = scim[scimList[scimGroup]](e, 200, entraToken, "GET", "/Groups?filter="+q(`id eq "`+g.ID+`" and members eq "`+ben+`"`)+"&excludedAttributes=members", "")
	if l.TotalResults != 1 {
		t.Errorf("membership check %+v", l)
	}

	// Okta: rename with a path-less replace (id and displayName), members by value filter.
	scim[scimGroup](e, 200, oktaToken, "PATCH", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"replace","value":{"id":"`+g.ID+`","displayName":"Sales"}}]}`)
	scim[scimGroup](e, 200, oktaToken, "PATCH", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"add","path":"members","value":[{"value":"`+cal+`","display":"cal@example.com"}]}]}`)
	scim[scimGroup](e, 200, oktaToken, "PATCH", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"remove","path":"members[value eq \"`+ben+`\"]"}]}`)
	got := scim[scimGroup](e, 200, oktaToken, "GET", "/Groups/"+g.ID, "")
	if got.DisplayName != "Sales" || !slices.Equal(memberIDs(got.Members), []string{cal}) {
		t.Errorf("after Okta's patches %+v", got)
	}
	// Okta's PUT replaces members.
	put := scim[scimGroup](e, 200, oktaToken, "PUT", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Sales","members":[{"value":"`+ann+`"},{"value":"`+ben+`"}]}`)
	if ids := memberIDs(put.Members); !slices.Equal(sorted(ids...), sorted(ann, ben)) {
		t.Errorf("after the put %v", ids)
	}

	// Members must be users provisioned here; names don't clash with configured groups.
	local, _ := e.store.CreateLocalUser(e.ctx(), "dave@example.com", "Dave", true)
	scimFails(e, oktaToken, "PATCH", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"value":"`+local.ID+`"}]}]}`, 400, "invalidValue")
	staff := scim[scimGroup](e, 201, oktaToken, "POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"staff"}`)
	if gr, _ := e.store.ProvisionedGroup(e.ctx(), staff.ID); gr.Group.Name != "staff-2" {
		t.Errorf("a group named like a configured one: %q", gr.Group.Name)
	}
	scimFails(e, oktaToken, "POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"STAFF"}`, 409, "uniqueness")
	scimFails(e, oktaToken, "PATCH", "/Groups/"+g.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"owners","value":[]}]}`, 400, "invalidPath")

	// Audited, so sent to webhooks.
	if evs, _ := e.store.AuditEvents(e.ctx(), "group_member_added", 20); len(evs) != 5 {
		t.Errorf("group_member_added events %d", len(evs))
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "group_member_removed", 20); len(evs) != 3 {
		t.Errorf("group_member_removed events %d", len(evs))
	}

	// Deleting a group deletes the Gatehouse group; deleting a user takes it out of groups.
	if st, _, raw := e.scimCall(oktaToken, "DELETE", "/Users/"+ben, ""); st != 204 {
		t.Fatalf("delete user %d %s", st, raw)
	}
	if ids := memberIDs(scim[scimGroup](e, 200, oktaToken, "GET", "/Groups/"+g.ID, "").Members); !slices.Equal(ids, []string{ann}) {
		t.Errorf("after deleting ben %v", ids)
	}
	if st, _, raw := e.scimCall(oktaToken, "DELETE", "/Groups/"+g.ID, ""); st != 204 {
		t.Fatalf("delete group %d %s", st, raw)
	}
	if _, err := e.store.GroupByName(e.ctx(), "Sales-Marketing"); err == nil {
		t.Error("the group is still there")
	}
	scimFails(e, oktaToken, "GET", "/Groups/"+g.ID, "", 404, "")
}

func sorted(s ...string) []string { s = slices.Clone(s); slices.Sort(s); return s }

func TestSCIMAuthAndDiscovery(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, `  delete: delete
`)
	for _, tok := range []string{"", "wrong", entraToken + "x"} {
		st, h, raw := e.scimCall(tok, "GET", "/Users", "")
		var er scimErrorBody
		json.Unmarshal(raw, &er)
		if st != 401 || h.Get("WWW-Authenticate") != `Bearer realm="gatehouse-scim"` || er.Status != "401" {
			t.Errorf("token %q: %d %v %s", tok, st, h, raw)
		}
	}
	// Audited once a minute per network, not per request.
	if evs, _ := e.store.AuditEvents(e.ctx(), "scim_auth_failed", 10); len(evs) != 1 {
		t.Errorf("scim_auth_failed events %d", len(evs))
	}
	// Discovery.
	spc := scim[scimServiceProvider](e, 200, entraToken, "GET", "/ServiceProviderConfig", "")
	if !spc.Patch.Supported || spc.Bulk.Supported || !spc.Filter.Supported || spc.Filter.MaxResults != 200 || spc.AuthenticationSchemes[0].Type != "oauthbearertoken" {
		t.Errorf("service provider config %+v", spc)
	}
	rts := scim[scimList[scimResourceTypeBody]](e, 200, entraToken, "GET", "/ResourceTypes", "")
	if rts.TotalResults != 2 || rts.Resources[0].Endpoint != "/Users" || len(rts.Resources[0].SchemaExtensions) != 1 {
		t.Errorf("resource types %+v", rts)
	}
	scim[scimResourceTypeBody](e, 200, entraToken, "GET", "/ResourceTypes/Group", "")
	schemas := scim[scimList[scimSchemaBody]](e, 200, entraToken, "GET", "/Schemas", "")
	if schemas.TotalResults != 3 {
		t.Errorf("schemas %+v", schemas)
	}
	sc := scim[scimSchemaBody](e, 200, entraToken, "GET", "/Schemas/"+config.SCIMEnterprise, "")
	if len(sc.Attributes) != 2 || sc.Attributes[0].Name != "department" {
		t.Errorf("enterprise schema %+v", sc)
	}
	scimFails(e, entraToken, "GET", "/Schemas/urn:nope", "", 404, "")
	scimFails(e, entraToken, "GET", "/Bulk", "", 404, "")
	// Wrong media type.
	req, _ := http.NewRequest("POST", e.issuer+"/scim/v2/Users", bytes.NewReader([]byte(`userName=x`)))
	req.Header.Set("Authorization", "Bearer "+entraToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 415 {
		t.Errorf("form body: %v %v", res, err)
	}

	// scim.delete: delete deletes the account.
	id := scim[scimUser](e, 201, entraToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"gone@example.com"}`).ID
	if st, _, _ := e.scimCall(entraToken, "DELETE", "/Users/"+id, ""); st != 204 {
		t.Fatalf("delete %d", st)
	}
	if _, err := e.store.User(e.ctx(), id); err == nil {
		t.Error("the account is still there")
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "account_deleted", 10); len(evs) != 1 {
		t.Errorf("account_deleted events %d", len(evs))
	}
}

func TestSCIMOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if st, _, _ := e.scimCall(entraToken, "GET", "/Users", ""); st != 404 {
		t.Errorf("SCIM without clients: %d", st)
	}
}

func TestSCIMLinkUpstream(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "  link_upstream: test\n")
	id := scim[scimUser](e, 201, entraToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName":"alice@example.com","externalId":"alice-sub","emails":[{"value":"alice@example.com","primary":true}]}`).ID
	// The account signs in through the upstream: its subject is the externalId.
	e.idp.setUser(fakeUser{Sub: "alice-sub", Email: "alice@example.com", Verified: true})
	b := e.browser()
	tokens := b.loginTokens(webReq())
	if c := idtClaims(t, tokens.IDToken); c.Subject != id {
		t.Errorf("signed in as %q, provisioned %q", c.Subject, id)
	}
	// Another account with the same externalId is refused.
	scimFails(e, entraToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice2@example.com","externalId":"alice-sub"}`, 409, "uniqueness")
}

func TestSCIMAdmin(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "")
	ann := scim[scimUser](e, 201, oktaToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ann@example.com"}`)
	scim[scimGroup](e, 201, entraToken, "POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"G"}`)
	out := as[SCIMInfo](e.mustAdmin(200, "GET", "/scim", nil))
	if out.Delete != "disable" || len(out.Clients) != 2 || out.Clients[0].ID != "entra" || out.Clients[0].Groups != 1 || out.Clients[1].Users != 1 ||
		out.Clients[1].LastActivityAt == 0 || out.Clients[1].DisabledUsers != 0 || out.Attributes == nil {
		t.Errorf("admin view %+v", out)
	}
	// A provisioned user's page says where the account is managed.
	if d := as[adminUserDetail](e.mustAdmin(200, "GET", "/users/"+ann.ID, nil)); d.Directory == nil || d.Directory.Kind != "scim" || d.Directory.ID != "okta" ||
		d.Security.PasswordOwner != "provisioned_account" {
		t.Errorf("provisioned user %+v %+v", d.Directory, d.Security)
	}
	if strings.Contains(e.mustAdmin(200, "GET", "/scim", nil).String(), "sha256") {
		t.Error("token hashes shown")
	}
}

func TestSCIMConfig(t *testing.T) {
	t.Parallel()
	h := config.HashSecret(entraToken)
	base := `
issuer: https://id.example.com
attributes: [{name: dept}]
scim:
%s`
	for _, c := range []struct{ yaml, want string }{
		{"  clients: [{id: entra, token_hash: " + h + "}]\n", ""},
		{"  clients: [{id: entra, token_hash: " + h + "}]\n  attributes: {dept: department}\n", "not one of"},
		{"  clients: [{id: entra, token_hash: " + h + "}]\n  attributes: {nope: title}\n", "no attribute"},
		{"  clients: [{id: entra}]\n", "token_hash"},
		{"  clients: [{id: entra, token_hash: plain}]\n", "sha256"},
		{"  clients: [{id: Entra!, token_hash: " + h + "}]\n", "id"},
		{"  clients: [{id: a, token_hash: " + h + "}, {id: a, token_hash: " + h + "}]\n", "duplicate"},
		{"  clients: [{id: a, token_hash: " + h + "}]\n  delete: purge\n", "scim.delete"},
		{"  clients: [{id: a, token_hash: " + h + "}]\n  link_upstream: nope\n", "link_upstream"},
		{"  clients: [{id: a, token_hash: " + h + "}]\n  max_results: 5000\n", "max_results"},
	} {
		_, err := config.Parse([]byte(fmt.Sprintf(base, c.yaml)), t.TempDir())
		if c.want == "" && err != nil {
			t.Errorf("%q: %v", c.yaml, err)
		}
		if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%q: %v, want %q", c.yaml, err, c.want)
		}
	}
}

// scimSignedIn provisions alice (linked to the test upstream) and signs her in there.
func scimSignedIn(t *testing.T, e *env) (string, *browser) {
	t.Helper()
	id := scim[scimUser](e, 201, entraToken, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName":"alice@example.com","externalId":"alice-sub","emails":[{"value":"alice@example.com","primary":true}]}`).ID
	e.idp.setUser(fakeUser{Sub: "alice-sub", Email: "alice@example.com", Verified: true})
	b := e.browser()
	a := webReq()
	if u := b.follow(b.signInWith(a, "test").String()); u.Path == "/ui/consent" {
		b.consent(u, "allow", false)
	}
	return id, b
}

func TestSCIMLocalPasswords(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "  link_upstream: test\n  trust_email: true\n"+emailCodeYAML)
	id, b := scimSignedIn(t, e)

	// No password from the account page, a required action, or an admin's reset link.
	acct := account(t, b)
	if acct.Security.Features.Password {
		t.Errorf("the account page offers a password: %+v", acct.Security.Features)
	}
	if st, out := b.call("POST", "/api/v1/account/password", acct.CSRF, map[string]any{"new": "a whole new password"}); st != 409 || out.Error != "provisioned_account" {
		t.Errorf("password set: %d %v", st, out)
	}
	if st, out := e.admin("POST", "/users/"+id+"/reset-link", nil); st != 409 || out.Error != "provisioned_account" {
		t.Errorf("reset link: %d %v", st, out)
	}

	// A password the account got before (scim.local_passwords was on): no reset link by
	// email (with the answer a link would get), and no sign-in with it.
	hash, err := password.Hash(e.ctx(), ipFrom(e.ctx()), "an old long password")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetPassword(e.ctx(), id, hash); err != nil {
		t.Fatal(err)
	}
	if st, out := e.browser().send("/api/v1/password/forgot", map[string]any{"email": "alice@example.com"}); st != 200 || !as[apiEmailSent](out).Email {
		t.Errorf("forgot: %d %v", st, out)
	}
	pb := e.browser()
	pid, csrf := pb.loginPage(webReq())
	if st, out := pb.call("POST", "/api/v1/interactions/"+pid+"/password", csrf, map[string]any{"email": "alice@example.com", "password": "an old long password"}); st != 403 || out.Error != "provisioned_account" {
		t.Errorf("password sign-in: %d %v", st, out)
	}
	if st, out := pb.call("POST", "/api/v1/interactions/"+pid+"/password", csrf, map[string]any{"email": "alice@example.com", "password": "wrong long password"}); st != 401 || out.Error != "invalid_credentials" {
		t.Errorf("wrong password: %d %v", st, out)
	}

	// Email codes: the account signs in through the provider (link_upstream), so none is
	// sent; the answer is the one for any address.
	cb := e.browser()
	cid, ccsrf := cb.loginPage(webReq())
	if st, out := cb.askEmailCode(cid, ccsrf, "alice@example.com"); st != 200 || out.Stage != "email_code" {
		t.Errorf("email code: %d %v", st, out)
	}
	e.gh.waitMail(5 * time.Second)
	if n := e.mail.countTo("alice@example.com"); n != 0 {
		t.Errorf("%d emails to a provisioned account", n)
	}
}

func TestSCIMLocalPasswordsAllowed(t *testing.T) {
	t.Parallel()
	e := scimEnv(t, "  link_upstream: test\n  local_passwords: true\nlocal: {signup: invite}\n")
	id, b := scimSignedIn(t, e)
	if acct := account(t, b); !acct.Security.Features.Password {
		t.Errorf("no password offered: %+v", acct.Security.Features)
	}
	if st, out := e.admin("POST", "/users/"+id+"/reset-link", nil); st != 200 {
		t.Errorf("reset link: %d %v", st, out)
	}
}
