package server

import (
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// The admin API's user pages and the changes made from them: the paged user list, a user's
// security settings, profile edits, removing passkeys and linked sign-ins, ending every
// session, and the audit log's filters.

type auditList = adminAuditList

func (e *env) auditOf(query string) auditList {
	e.t.Helper()
	return as[auditList](e.mustAdmin(200, "GET", "/audit?"+query, nil))
}

// lastAudit is the newest audit event named event about userID (nil if none).
func (e *env) lastAudit(event, userID string) *store.AuditEvent {
	e.t.Helper()
	list := e.auditOf(url.Values{"event": {event}, "user_id": {userID}, "limit": {"1"}}.Encode())
	if len(list.Events) == 0 {
		return nil
	}
	return list.Events[0]
}

func TestAdminUserListPaging(t *testing.T) {
	t.Parallel()
	e := newEnv(t, consoleYAML)
	var invited []string
	for i := range 7 {
		inv := as[adminInvitation](e.mustAdmin(201, "POST", "/users", adminInviteBody{Email: fmt.Sprintf("user%d@example.com", i), Name: fmt.Sprintf("User %d", i)}))
		invited = append(invited, inv.User.ID)
	}
	signedIn := e.consoleLoginUser(person("zed"))

	// Every page in order, newest first, none twice; total is all of them on every page.
	page := func(query string) adminUserList {
		return as[adminUserList](e.mustAdmin(200, "GET", "/users?"+query, nil))
	}
	var seen []string
	cursor, pages := "", 0
	for {
		p := page(url.Values{"limit": {"3"}, "cursor": {cursor}}.Encode())
		if want := int64(min(pages, 1) + 8); p.Total != want { // the late user counts from the second page
			t.Fatalf("page %d: total %d, want %d", pages+1, p.Total, want)
		}
		if len(p.Users) > 3 {
			t.Fatalf("page of %d", len(p.Users))
		}
		for _, u := range p.Users {
			if slices.Contains(seen, u.ID) {
				t.Fatalf("%s listed twice", u.ID)
			}
			seen = append(seen, u.ID)
		}
		pages++
		if pages == 1 {
			// A user created while paging doesn't shift the pages after the first.
			e.mustAdmin(201, "POST", "/users", adminInviteBody{Email: "late@example.com"})
		}
		if cursor = p.NextCursor; cursor == "" {
			break
		}
	}
	// (The late user is newer than the first page, but made in the same second as the
	// others: it may sort after the cursor by its ID, so it may be listed.)
	if pages != 3 || len(seen) < 8 || len(seen) > 9 {
		t.Fatalf("%d pages, %d users", pages, len(seen))
	}
	for _, id := range append(invited, signedIn) {
		if !slices.Contains(seen, id) {
			t.Errorf("%s not listed", id)
		}
	}
	// Without parameters, the first page of the default size (every user, here).
	if all := page(""); len(all.Users) != 9 || all.Total != 9 || all.NextCursor != "" {
		t.Errorf("no parameters: %d users, total %d, next %q", len(all.Users), all.Total, all.NextCursor)
	}

	// Filters: status, provider, part of an address or a name.
	e.mustAdmin(204, "POST", "/users/"+invited[0]+"/disable", nil)
	if _, err := e.store.RecordLockoutFailure(e.ctx(), invited[1], 1, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.store.AddPasskey(e.ctx(), &store.Passkey{ID: "pk-1", UserID: invited[2], Name: "Laptop", Credential: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string][]string{
		"status=disabled":   {invited[0]},
		"status=locked":     {invited[1]},
		"upstream=test":     {signedIn},
		"q=user3%40example": {invited[3]},
		"q=USER+4":          {invited[4]},
		"q=" + signedIn:     {signedIn},
		"q=100%25":          {},
	} {
		p := page(query)
		var got []string
		for _, u := range p.Users {
			got = append(got, u.ID)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) || p.Total != int64(len(want)) {
			t.Errorf("%s: %v (total %d), want %v", query, got, p.Total, want)
		}
	}
	if p := page("status=active"); p.Total != 8 {
		t.Errorf("active: %d", p.Total)
	}
	if p := page("status=unverified"); p.Total != 8 { // the invited ones (zed's provider vouched)
		t.Errorf("unverified: %d", p.Total)
	}
	// The rows carry factors and lockouts.
	for _, u := range page("limit=200").Users {
		switch u.ID {
		case invited[1]:
			if u.LockedUntil <= time.Now().Unix() {
				t.Errorf("locked user's locked_until %d", u.LockedUntil)
			}
		case invited[2]:
			if u.MFA.Passkeys != 1 || u.MFA.TOTP || u.LockedUntil != 0 {
				t.Errorf("passkey user %+v %d", u.MFA, u.LockedUntil)
			}
		}
	}
	for _, q := range []string{"cursor=bm9wZQ", "cursor=!!", "status=asleep", "limit=-1", "limit=x"} {
		if st, out := e.admin("GET", "/users?"+q, nil); st != 400 {
			t.Errorf("%s: %d %v", q, st, out)
		}
	}
	if p := page("limit=5000"); len(p.Users) != 9 {
		t.Errorf("limit above the maximum: %d", len(p.Users))
	}
}

type adminInviteBody struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// consoleLoginUser signs u in (through the console's sign-in) and returns their user ID.
func (e *env) consoleLoginUser(u fakeUser) string {
	e.t.Helper()
	e.consoleLogin(u)
	return e.userID(u.Email)
}

func TestAdminUserDetailAndChanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t, consoleYAML, orgsOn)
	admin := e.consoleLogin(person("alice"))
	operator := e.consoleLogin(person("olive"))
	viewer := e.consoleLogin(person("vic"))
	bob := e.consoleLoginUser(person("bob"))
	ctx := e.ctx()
	// Passkeys on (after the sign-ins, which then go straight to the provider).
	on := true
	e.cfg.Passkeys.Enabled = &on
	if err := e.store.AddPasskey(ctx, &store.Passkey{ID: "pk-bob", UserID: bob, Name: "Phone", Credential: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	// A sign-in with a provider that is no longer configured.
	if err := e.store.LinkIdentity(ctx, bob, &store.Profile{Upstream: "gone", Subject: "bob-at-gone", Email: "bob@gone.example"}); err != nil {
		t.Fatal(err)
	}
	org := as[store.Organization](e.mustAdmin(201, "POST", "/organizations", adminOrgBody{Name: "Acme", Slug: "acme"}))
	e.mustAdmin(204, "PUT", "/organizations/acme/members/"+bob, adminMemberBody{Role: "admin", Roles: []string{"billing"}})

	st, out := viewer.admin("GET", "/users/"+bob, nil)
	if st != 200 {
		t.Fatalf("detail: %d %v", st, out)
	}
	d := as[adminUserDetail](out)
	if d.User.ID != bob || d.Security.Passkeys != 1 || d.Security.SignInMethods != 2 || d.Security.TOTP || d.Security.HasPassword ||
		d.Security.LockedUntil != 0 || len(d.Sessions) != 1 {
		t.Errorf("security %+v, %d sessions", d.Security, len(d.Sessions))
	}
	if len(d.Passkeys) != 1 || d.Passkeys[0].ID != "pk-bob" || d.Passkeys[0].Name != "Phone" {
		t.Errorf("passkeys %+v", d.Passkeys)
	}
	var test, gone adminIdentity
	for _, id := range d.Identities {
		switch id.Upstream {
		case "test":
			test = id
		case "gone":
			gone = id
		}
	}
	if len(d.Identities) != 2 || test.Subject != "bob-sub" || test.Provider != "Test IdP" || !test.Configured || test.LinkedAt == 0 ||
		gone.Configured || gone.Email != "bob@gone.example" {
		t.Errorf("identities %+v", d.Identities)
	}
	if len(d.Organizations) != 1 || d.Organizations[0].ID != org.ID || d.Organizations[0].Slug != "acme" || d.Organizations[0].Role != "admin" ||
		!slices.Equal(d.Organizations[0].Roles, []string{"billing"}) {
		t.Errorf("organizations %+v", d.Organizations)
	}
	if st, _ := viewer.admin("GET", "/users/nobody", nil); st != 404 {
		t.Errorf("unknown user: %d", st)
	}

	// Editing the profile is an admin's.
	name, email := "Robert", "robert@example.com"
	for _, b := range []*consoleBrowser{viewer, operator} {
		if st, out := b.admin("PATCH", "/users/"+bob, adminUserPatch{Name: &name}); st != 403 || out.Error != "forbidden" {
			t.Errorf("PATCH by a lower level: %d %v", st, out)
		}
	}
	st, out = admin.admin("PATCH", "/users/"+bob, adminUserPatch{Name: &name, Email: &email})
	if st != 200 {
		t.Fatalf("PATCH: %d %v", st, out)
	}
	if u := as[store.User](out); u.Name != "Robert" || u.Email != email || u.EmailVerified {
		t.Errorf("after the edit %+v", u)
	}
	if ev := e.lastAudit("user_updated", bob); ev == nil || ev.Detail["by"] != "admin:"+admin.user || fmt.Sprint(ev.Detail["fields"]) != "[name email]" {
		t.Errorf("user_updated %+v", ev)
	}
	if e.lastAudit("email_changed", bob) == nil {
		t.Error("no email_changed")
	}
	yes := true
	if u := as[store.User](e.mustAdmin(200, "PATCH", "/users/"+bob, adminUserPatch{EmailVerified: &yes})); !u.EmailVerified {
		t.Error("not marked verified")
	}
	if ev := e.lastAudit("email_verified", bob); ev == nil || ev.Detail["by"] != "admin" {
		t.Errorf("email_verified %+v", ev)
	}
	taken, bad, long := "alice@example.com", "not-an-address", string(make([]byte, 200))
	for _, c := range []struct {
		patch adminUserPatch
		st    int
		err   string
	}{
		{adminUserPatch{Email: &taken}, 409, "email_taken"},
		{adminUserPatch{Email: &bad}, 400, "invalid_email"},
		{adminUserPatch{Name: &long}, 400, "invalid_name"},
	} {
		if st, out := admin.admin("PATCH", "/users/"+bob, c.patch); st != c.st || out.Error != c.err {
			t.Errorf("%+v: %d %v", c.patch, st, out)
		}
	}
	if st, _ := admin.admin("PATCH", "/users/nobody", adminUserPatch{Name: &name}); st != 404 {
		t.Errorf("PATCH unknown user: %d", st)
	}

	// Removing sign-ins is an operator's, with a recent sign-in.
	if st, out := viewer.admin("DELETE", "/users/"+bob+"/passkeys/pk-bob", nil); st != 403 {
		t.Errorf("viewer removes a passkey: %d %v", st, out)
	}
	e.cfg.Admin.Console.ReauthWindow = 1
	for _, path := range []string{"/passkeys/pk-bob", "/identities/" + test.ID} {
		if st, out := operator.admin("DELETE", "/users/"+bob+path, nil); st != 401 || out.Error != "reauth_required" {
			t.Errorf("%s with a stale sign-in: %d %v", path, st, out)
		}
	}
	e.cfg.Admin.Console.ReauthWindow = 0
	if st, out := operator.admin("DELETE", "/users/"+admin.user+"/passkeys/pk-bob", nil); st != 404 {
		t.Errorf("another user's passkey: %d %v", st, out)
	}
	if st, out := operator.admin("DELETE", "/users/"+bob+"/passkeys/pk-bob", nil); st != 204 {
		t.Fatalf("remove passkey: %d %v", st, out)
	}
	if ev := e.lastAudit("passkey_removed", bob); ev == nil || ev.Detail["by"] != "admin:"+operator.user || ev.Detail["passkey"] != "pk-bob" {
		t.Errorf("passkey_removed %+v", ev)
	}
	// The provider sign-in is now bob's only way in: it stays. The dead one can go.
	if st, out := operator.admin("DELETE", "/users/"+bob+"/identities/"+test.ID, nil); st != 409 || out.Error != "last_sign_in_method" {
		t.Errorf("unlink the last sign-in: %d %v", st, out)
	}
	if st, out := operator.admin("DELETE", "/users/"+bob+"/identities/"+gone.ID, nil); st != 204 {
		t.Errorf("unlink a dead provider: %d %v", st, out)
	}
	if ev := e.lastAudit("identity_unlinked", bob); ev == nil || ev.Detail["upstream"] != "gone" || ev.Detail["by"] != "admin:"+operator.user {
		t.Errorf("identity_unlinked %+v", ev)
	}
	if st, _ := operator.admin("DELETE", "/users/"+bob+"/identities/"+gone.ID, nil); st != 404 {
		t.Errorf("unlink twice: %d", st)
	}
	d = as[adminUserDetail](e.mustAdmin(200, "GET", "/users/"+bob, nil))
	if len(d.Passkeys) != 0 || len(d.Identities) != 1 || d.Security.SignInMethods != 1 {
		t.Errorf("after the removals: %d passkeys, %d identities, %d methods", len(d.Passkeys), len(d.Identities), d.Security.SignInMethods)
	}
	// Ending sessions is an operator's.
	if st, _ := viewer.admin("POST", "/users/"+bob+"/sessions/revoke", adminRevokeBody{}); st != 403 {
		t.Errorf("viewer ends sessions: %d", st)
	}
	if st, out := operator.admin("POST", "/users/"+bob+"/sessions/revoke", adminRevokeBody{}); st != 200 || as[adminSignOut](out).Sessions != 1 {
		t.Errorf("operator ends sessions: %d %v", st, out)
	}
}

type adminOrgBody struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type adminMemberBody struct {
	Role  string   `json:"role"`
	Roles []string `json:"roles"`
}

type adminRevokeBody struct {
	Grants bool `json:"grants"`
}

func TestAdminRevokeAllSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	b.rpLogin("rp", "https://rp.example.com/cb")
	b2 := e.browser()
	b2.rpLogin("rp", "https://rp.example.com/cb")
	uid := userID(t, e, "alice@example.com")
	if sess, _ := e.store.UserSessions(e.ctx(), uid); len(sess) != 2 {
		t.Fatalf("%d sessions", len(sess))
	}
	e.gh.waitDeliveries(5 * time.Second)
	e.hooks.take()

	// Sessions only: the grants stay; each session's client hears of it.
	out := as[adminSignOut](e.mustAdmin(200, "POST", "/users/"+uid+"/sessions/revoke", nil))
	if out.Sessions != 2 || out.Grants != 0 {
		t.Errorf("revoke sessions: %+v", out)
	}
	if sess, _ := e.store.UserSessions(e.ctx(), uid); len(sess) != 0 {
		t.Errorf("%d sessions left", len(sess))
	}
	e.gh.waitDeliveries(5 * time.Second)
	if got := e.logoutTokens(e.hooks.take())[e.hooks.srv.URL+"/rp/logout"]; len(got) != 2 {
		t.Errorf("%d back-channel logouts", len(got))
	}
	grants, _ := e.store.Grants(e.ctx(), store.GrantFilter{UserID: uid})
	if len(grants) == 0 {
		t.Fatal("no grants")
	}
	if ev := e.lastAudit("sessions_revoked", uid); ev == nil || ev.Detail["by"] != "admin" || ev.Detail["sessions"] != float64(2) {
		t.Errorf("sessions_revoked %+v", ev)
	}

	// With grants: every app's access ends too.
	b.rpLogin("rp", "https://rp.example.com/cb")
	grants, _ = e.store.Grants(e.ctx(), store.GrantFilter{UserID: uid})
	out = as[adminSignOut](e.mustAdmin(200, "POST", "/users/"+uid+"/sessions/revoke", adminRevokeBody{Grants: true}))
	if out.Sessions != 1 || out.Grants != int64(len(grants)) {
		t.Errorf("revoke sessions and grants: %+v (had %d grants)", out, len(grants))
	}
	if left, _ := e.store.Grants(e.ctx(), store.GrantFilter{UserID: uid}); len(left) != 0 {
		t.Errorf("%d grants left", len(left))
	}
	if ev := e.lastAudit("grants_revoked", uid); ev == nil || ev.Detail["grants"] != float64(out.Grants) {
		t.Errorf("grants_revoked %+v", ev)
	}
	if st, _ := e.admin("POST", "/users/nobody/sessions/revoke", nil); st != 404 {
		t.Errorf("unknown user: %d", st)
	}

	// The grants list names the user and the app.
	all := as[struct {
		Grants []adminGrantRow `json:"grants"`
	}](e.mustAdmin(200, "GET", "/grants?all=true&user_id="+uid, nil))
	if len(all.Grants) == 0 || all.Grants[0].UserEmail != "alice@example.com" || all.Grants[0].ClientName != "Relying Party" || all.Grants[0].Active {
		t.Errorf("grants %+v", all.Grants)
	}
	c := as[adminClientDetail](e.mustAdmin(200, "GET", "/clients/rp", nil))
	if c.ID != "rp" || c.Name != "Relying Party" || c.Entity == nil || c.Source != "config" || c.ActiveGrants != 0 || len(c.RedirectURIs) != 1 {
		t.Errorf("client %+v", c)
	}
}

func TestAdminAuditFilters(t *testing.T) {
	t.Parallel()
	e := newEnv(t, authzYAML, consoleYAML)
	ctx := e.ctx()
	base := time.Now().Unix() - 1000
	for i := range 6 {
		ev := &store.AuditEvent{TS: base + int64(i)*100, Event: "login_failed", ClientID: "web", IP: "192.0.2.1"}
		if i%2 == 1 {
			ev.ClientID, ev.IP = "spa", "198.51.100.7"
		}
		if err := e.store.Audit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string) int { return len(e.auditOf(q).Events) }
	for q, want := range map[string]int{
		"event=login_failed":                                 6,
		"event=login_failed&client_id=spa":                   3,
		"event=login_failed&ip=192.0.2.1":                    3,
		"client_id=web&ip=198.51.100.7":                      0,
		fmt.Sprintf("since=%d", base+250):                    3,
		fmt.Sprintf("until=%d", base+250):                    3,
		fmt.Sprintf("since=%d&until=%d", base+100, base+300): 2,
	} {
		if got := count("event=login_failed&" + q); got != want {
			t.Errorf("%s: %d, want %d", q, got, want)
		}
	}
	// Pages: next_before until the last.
	p := e.auditOf("event=login_failed&limit=4")
	if len(p.Events) != 4 || p.NextBefore != p.Events[3].ID {
		t.Fatalf("first page %d, next %d", len(p.Events), p.NextBefore)
	}
	if p2 := e.auditOf(fmt.Sprintf("event=login_failed&limit=4&before=%d", p.NextBefore)); len(p2.Events) != 2 || p2.NextBefore != 0 {
		t.Errorf("second page %d, next %d", len(p2.Events), p2.NextBefore)
	}
	if st, _ := e.admin("GET", "/audit?since=yesterday", nil); st != 400 {
		t.Errorf("bad since: %d", st)
	}

	// The event names, for a picker.
	names := as[struct {
		Events []adminAuditEventName `json:"events"`
	}](e.mustAdmin(200, "GET", "/audit/events", nil))
	types := map[string]string{}
	for _, n := range names.Events {
		types[n.Name] = n.WebhookType
	}
	for name, typ := range map[string]string{"login": "login.succeeded", "user_updated": "user.updated", "sessions_revoked": "session.ended",
		"grants_revoked": "grant.revoked", "token_refreshed": ""} {
		if got, ok := types[name]; !ok || got != typ {
			t.Errorf("%s: %q (listed %v), want %q", name, got, ok, typ)
		}
	}
	if !slices.IsSortedFunc(names.Events, func(a, b adminAuditEventName) int { return compareStrings(a.Name, b.Name) }) {
		t.Error("event names not sorted")
	}

	// The attribute definitions.
	attrs := as[struct {
		Attributes []adminAttribute `json:"attributes"`
	}](e.mustAdmin(200, "GET", "/attributes", nil))
	if len(attrs.Attributes) != 2 || attrs.Attributes[0] != (adminAttribute{Name: "dept", Type: "string", Label: "Department", UserEditable: true, Pattern: "[a-z]+", MaxLength: 256, MaxItems: 20}) ||
		attrs.Attributes[1].Name != "level" || attrs.Attributes[1].Type != "int" {
		t.Errorf("attributes %+v", attrs.Attributes)
	}

	// The dashboard counts the day's sign-ins.
	e.consoleLogin(person("dora"))
	stats := as[adminDashboard](e.mustAdmin(200, "GET", "/stats", nil))
	if stats.Logins24h != 1 || stats.ActiveUsers24h != 1 || stats.FailedLogins24h != 6 {
		t.Errorf("stats: %d logins, %d users, %d failed", stats.Logins24h, stats.ActiveUsers24h, stats.FailedLogins24h)
	}
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
