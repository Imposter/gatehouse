package server

import (
	"slices"
	"testing"
)

// The fields the console's People pages read besides the records: the user list's
// sign-in providers, and an organization's members' join times and custom roles.

func TestAdminPeopleExtras(t *testing.T) {
	t.Parallel()
	e := newEnv(t, orgYAML)

	list := as[adminUserList](e.mustAdmin(200, "GET", "/users?limit=1", nil))
	if len(list.Upstreams) != 1 || list.Upstreams[0] != (adminUpstream{ID: "test", Name: "Test IdP", Kind: "upstream"}) {
		t.Errorf("upstreams %+v", list.Upstreams)
	}

	inv := as[adminInvitation](e.mustAdmin(201, "POST", "/users", adminInviteBody{Email: "member@example.com", Name: "Member"}))
	e.mustAdmin(201, "POST", "/organizations", OrgSpec{Name: "Acme", Slug: "acme"})
	e.mustAdmin(204, "PUT", "/organizations/acme/members/"+inv.User.ID, apiOrgRoleBody{Role: "member", Roles: []string{"billing"}})
	var org struct {
		Members     []OrgMemberView `json:"members"`
		CustomRoles []string        `json:"custom_roles"`
	}
	e.mustAdmin(200, "GET", "/organizations/acme", nil).into(&org)
	if len(org.Members) != 1 || org.Members[0].JoinedAt == 0 || !slices.Equal(org.Members[0].Roles, []string{"billing"}) {
		t.Errorf("members %+v", org.Members)
	}
	if !slices.Equal(org.CustomRoles, []string{"billing"}) {
		t.Errorf("custom roles %v", org.CustomRoles)
	}
}
