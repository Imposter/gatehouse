package config

import (
	"encoding/json"
	"strings"
	"testing"
)

const authzClient = `clients: [{client_id: app, redirect_uris: ["https://app.example.com/cb"], access: {any_user: true}%s}]
`

func TestCompositeRoles(t *testing.T) {
	c, err := Parse([]byte(base+`
groups:
  - {name: staff, members: {domains: [example.com]}}
  - {name: eng, parent: staff}
roles:
  admin: {emails: [alice@example.com], includes: [editor]}
  editor: {groups: [eng], includes: [viewer]}
  viewer: {domains: [example.com]}
  auditor: {}
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sub := &Subject{Email: "alice@example.com", EmailVerified: true}
	if got := strings.Join(c.RolesFor(sub, nil), " "); got != "admin editor viewer" {
		t.Errorf("alice: %q", got)
	}
	// Roles granted to a group reach its members, and the roles they include follow.
	sub = &Subject{Email: "bob@other.example", EmailVerified: true, Groups: []string{"eng"}}
	if got := strings.Join(c.RolesFor(sub, nil), " "); got != "editor viewer" {
		t.Errorf("bob: %q", got)
	}
	// A role with no rule is granted only by assignment.
	sub = &Subject{Email: "carol@other.example"}
	if got := strings.Join(c.RolesFor(sub, []string{"auditor", "gone"}), " "); got != "auditor" {
		t.Errorf("carol: %q", got)
	}
	if got := c.RolesFor(&Subject{}, nil); got == nil || len(got) != 0 {
		t.Errorf("nobody: %#v", got)
	}
}

func TestAuthzConfigRejects(t *testing.T) {
	cases := map[string]string{
		"role cycle":           "roles:\n  a: {includes: [b]}\n  b: {includes: [c]}\n  c: {includes: [a]}\n",
		"role self":            "roles:\n  a: {includes: [a]}\n",
		"unknown include":      "roles:\n  a: {includes: [nope]}\n",
		"bad role name":        "roles:\n  \"a b\": {any_user: true}\n",
		"group cycle":          "groups: [{name: a, parent: b}, {name: b, parent: a}]\n",
		"unknown parent":       "groups: [{name: a, parent: b}]\n",
		"duplicate group":      "groups: [{name: a}, {name: a}]\n",
		"bad group name":       "groups: [{name: \"/a\"}]\n",
		"groups in members":    "groups: [{name: a}, {name: b, members: {groups: [a]}}]\n",
		"group too deep":       "groups: [{name: g0}, {name: g1, parent: g0}, {name: g2, parent: g1}, {name: g3, parent: g2}, {name: g4, parent: g3}, {name: g5, parent: g4}, {name: g6, parent: g5}, {name: g7, parent: g6}, {name: g8, parent: g7}]\n",
		"bad rule group":       "roles:\n  a: {groups: [\"no such/group\"]}\n",
		"attr bad type":        "attributes: [{name: dept, type: float}]\n",
		"attr bad name":        "attributes: [{name: Dept}]\n",
		"attr dup":             "attributes: [{name: dept}, {name: dept}]\n",
		"attr required only":   "attributes: [{name: dept, required_at_signup: true}]\n",
		"attr bad pattern":     "attributes: [{name: dept, pattern: \"(\"}]\n",
		"attr pattern on bool": "attributes: [{name: admin, type: bool, pattern: x}]\n",
		"attr max length":      "attributes: [{name: dept, max_length: 5000}]\n",
		"reserved claim":       strings.Replace(authzClient, "%s", ", claims: [{claim: sub, value: x}]", 1),
		"reserved case":        strings.Replace(authzClient, "%s", ", claims: [{claim: Email, value: x}]", 1),
		"reserved roles":       strings.Replace(authzClient, "%s", ", claims: [{claim: resource_access, value: x}]", 1),
		"reserved locale":      strings.Replace(authzClient, "%s", ", claims: [{claim: locale, value: x}]", 1),
		"mapper two sources":   "attributes: [{name: dept}]\n" + strings.Replace(authzClient, "%s", ", claims: [{claim: d, attribute: dept, value: x}]", 1),
		"mapper no source":     strings.Replace(authzClient, "%s", ", claims: [{claim: d}]", 1),
		"mapper unknown attr":  strings.Replace(authzClient, "%s", ", claims: [{claim: d, attribute: dept}]", 1),
		"mapper bad groups":    strings.Replace(authzClient, "%s", ", claims: [{claim: g, groups: ids}]", 1),
		"mapper bad tokens":    strings.Replace(authzClient, "%s", ", claims: [{claim: c, value: x, tokens: [saml]}]", 1),
		"mapper map value":     strings.Replace(authzClient, "%s", ", claims: [{claim: c, value: {a: 1}}]", 1),
		"mapper dup claim":     strings.Replace(authzClient, "%s", ", claims: [{claim: c, value: x}, {claim: c, value: y}]", 1),
		"mapper upstream":      strings.Replace(authzClient, "%s", ", claims: [{claim: c, upstream_claim: hd, upstream: nope}]", 1),
		"resource id mapper":   "resources: [{url: \"https://api.example.com\", access: {any_user: true}, claims: [{claim: c, value: x, tokens: [id_token]}]}]\n",
		"bad groups claim":     strings.Replace(authzClient, "%s", ", groups_claim: ids", 1),
		"org without enabled":  strings.Replace(authzClient, "%s", ", organization: required", 1),
		"org bad mode":         "organizations: {enabled: true}\n" + strings.Replace(authzClient, "%s", ", organization: always", 1),
		"org reserved role":    "organizations: {enabled: true, roles: [owner]}\n",
		"client role cycle":    strings.Replace(authzClient, "%s", ", roles: {a: {includes: [b]}, b: {includes: [a]}}", 1),
		"inline unknown field": "roles:\n  a: {any_user: true, bogus: 1}\n",
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(base+raw), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The cycle is named.
	_, err := Parse([]byte(base+cases["role cycle"]), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "a") || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("role cycle error: %v", err)
	}
}

func TestAuthzConfigAccepts(t *testing.T) {
	c, err := Parse([]byte(base+`
organizations: {enabled: true, roles: [billing]}
attributes:
  - {name: dept, label: Department, user_editable: true, required_at_signup: true, pattern: "[a-z]+", max_length: 10}
  - {name: level, type: int}
  - {name: tags, type: string_list, max_items: 2}
`+strings.Replace(authzClient, "%s", `, groups_claim: paths, organization: optional,
  roles: {editor: {groups: [x]}, viewer: {}},
  claims: [{claim: dept, attribute: dept, scope: profile}, {claim: tier, value: gold, tokens: [access_token]},
           {claim: hd, upstream_claim: hd, upstream: google}, {claim: team, groups: names}]`, 1)+
		"groups: [{name: x}]\n"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cl := c.Clients[0]
	if !cl.Roles.Has("editor") || len(cl.Claims) != 4 || !cl.Claims[0].In(TokenUserinfo) || cl.Claims[1].In(TokenID) {
		t.Errorf("client %+v", cl)
	}
	if string(cl.Claims[1].Constant()) != `"gold"` {
		t.Errorf("constant %s", cl.Claims[1].Constant())
	}
	if got := c.KeptUpstreamClaims(); len(got) != 1 || got[0] != "hd" {
		t.Errorf("kept upstream claims %v", got)
	}
	scopes := strings.Join(c.AllScopes(), " ")
	if !strings.Contains(scopes, "groups") || !strings.Contains(scopes, "organization") {
		t.Errorf("scopes %s", scopes)
	}
	if !c.OrgRole("billing") || c.OrgRole("finance") || !c.OrgRole("owner") {
		t.Error("organization roles")
	}
}

func TestAttributeValues(t *testing.T) {
	c, err := Parse([]byte(base+`
attributes:
  - {name: dept, pattern: "[a-z]+", max_length: 5}
  - {name: on, type: bool}
  - {name: level, type: int}
  - {name: tags, type: string_list, max_items: 2, max_length: 3}
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		attr, in, out string
		empty, bad    bool
	}{
		{"dept", `" eng "`, `"eng"`, false, false},
		{"dept", `"Eng"`, "", false, true},    // pattern, in full
		{"dept", `"abcdef"`, "", false, true}, // too long
		{"dept", `"a\nb"`, "", false, true},   // control character
		{"dept", `"  "`, "", true, false},     // empty: removed
		{"dept", `null`, "", true, false},     // removed
		{"dept", `5`, "", false, true},        // wrong type
		{"on", `true`, `true`, false, false},  //
		{"on", `"yes"`, "", false, true},      //
		{"level", `42`, `42`, false, false},   //
		{"level", `4.5`, "", false, true},     //
		{"tags", `["a"," a","b"]`, `["a","b"]`, false, false},
		{"tags", `["a","b","c"]`, "", false, true}, // too many
		{"tags", `["abcd"]`, "", false, true},      // item too long
		{"tags", `[]`, "", true, false},
		{"tags", `"a"`, "", false, true},
	}
	for _, tc := range cases {
		out, empty, err := c.Attribute(tc.attr).ParseValue(json.RawMessage(tc.in))
		if (err != nil) != tc.bad || empty != tc.empty || (!tc.bad && !tc.empty && string(out) != tc.out) {
			t.Errorf("%s %s: %s %v %v", tc.attr, tc.in, out, empty, err)
		}
	}
}
