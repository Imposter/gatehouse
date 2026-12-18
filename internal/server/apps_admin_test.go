package server

import "testing"

// The clients list carries each client's active grants, as one client's page does.
func TestAdminClientsListActiveGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	e.browser().rpLogin("rp", "https://rp.example.com/cb")
	e.browser().rpLogin("rp", "https://rp.example.com/cb")
	list := as[struct {
		Clients []adminClientDetail `json:"clients"`
	}](e.mustAdmin(200, "GET", "/clients", nil))
	one := as[adminClientDetail](e.mustAdmin(200, "GET", "/clients/rp", nil))
	if one.ActiveGrants == 0 {
		t.Fatal("no active grants after two sign-ins")
	}
	found := false
	for _, c := range list.Clients {
		if c.ID == "rp" {
			found = true
			if c.ActiveGrants != one.ActiveGrants || c.Name == "" || c.Entity == nil {
				t.Errorf("list item %+v, the client's page says %d grants", c, one.ActiveGrants)
			}
		} else if c.ActiveGrants != 0 {
			t.Errorf("client %s: %d grants", c.ID, c.ActiveGrants)
		}
	}
	if !found {
		t.Errorf("rp not listed: %+v", list.Clients)
	}

	// Revoked grants don't count.
	uid := userID(t, e, "alice@example.com")
	e.mustAdmin(200, "POST", "/users/"+uid+"/sessions/revoke", adminRevokeBody{Grants: true})
	list = as[struct {
		Clients []adminClientDetail `json:"clients"`
	}](e.mustAdmin(200, "GET", "/clients", nil))
	for _, c := range list.Clients {
		if c.ActiveGrants != 0 {
			t.Errorf("after revoking: client %s has %d grants", c.ID, c.ActiveGrants)
		}
	}
}
