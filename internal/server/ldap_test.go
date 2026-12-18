package server

import (
	"fmt"
	"net/http/cookiejar"
	"slices"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

const (
	aliceDN  = "uid=alice,ou=people,dc=example,dc=com"
	bobDN    = "uid=bob,ou=people,dc=example,dc=com"
	adminsDN = "cn=Admins,ou=groups,dc=example,dc=com"
	devsDN   = "cn=devs,ou=groups,dc=example,dc=com"
)

func ldapPerson(dn, uid, uuid, mail, pw string, groups ...string) *fakeEntry {
	return &fakeEntry{DN: dn, Password: pw, Attrs: map[string][]string{
		"objectClass": {"inetOrgPerson"}, "uid": {uid}, "entryUUID": {uuid}, "mail": {mail}, "cn": {strings.ToUpper(uid[:1]) + uid[1:]},
		"memberOf": groups, "departmentNumber": {"R&D"},
	}}
}

// ldapEnv is Gatehouse with a directory (and local accounts off unless extra turns them on).
func ldapEnv(t *testing.T, f *fakeLDAP, ldapExtra string, extra ...string) *env {
	t.Helper()
	y := fmt.Sprintf(`
attributes:
  - {name: department}
ldap:
  - id: corp
    name: Corp directory
    url: ldap://%s
    insecure: true
    bind_dn: %s
    bind_password: %s
    trust_email: true
    users:
      base_dn: ou=people,dc=example,dc=com
      filter: (objectClass=inetOrgPerson)
      username_attributes: [uid, mail]
    attributes:
      id: entryUUID
      custom: {department: departmentNumber}
    groups:
      member_of: memberOf
      map:
        "cn=admins,ou=groups,dc=example,dc=com": admins
        "cn=devs,ou=groups,dc=example,dc=com": developers
%s`, f.addr(), fakeServiceDN, fakeServicePW, ldapExtra)
	return newEnv(t, append([]string{y}, extra...)...)
}

// ldapLogin signs in on the password form, in a browser without cookies; it returns the
// status, the answer and the request (to finish it with b.finish).
func (b *browser) ldapLogin(username, pw string) (int, reply, *authReq) {
	b.e.t.Helper()
	// A fresh start each time: no session from the sign-in before.
	b.jar, _ = cookiejar.New(nil)
	b.c.Jar = b.jar
	a := webReq()
	id, csrf := b.loginPage(a)
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": username, "password": pw})
	return st, out, a
}

func TestLDAPSignIn(t *testing.T) {
	t.Parallel()
	f := newFakeLDAP(t)
	f.add(ldapPerson(aliceDN, "alice", "8a6f0d0e-1111-4c1b-9a3b-000000000001", "Alice@Example.com", "alice-password", adminsDN))
	e := ldapEnv(t, f, "")
	b := e.browser()

	// The login page offers the password form for the directory, with a username.
	a := webReq()
	id, _ := b.loginPage(a)
	_, ix := b.interaction(id)
	if !ix.Local.Enabled || !ix.Local.Directory || ix.Local.Signup || ix.Local.Forgot {
		t.Errorf("login options %+v", ix.Local)
	}

	st, out, a := b.ldapLogin("alice", "alice-password")
	if st != 200 {
		t.Fatalf("sign-in %d %v", st, out)
	}
	tok := b.finish(out, a)
	c := idtClaims(t, tok.IDToken)
	if !slices.Contains(c.AMR, "pwd") || c.Email != "alice@example.com" || c.EmailVerified == nil || !*c.EmailVerified {
		t.Errorf("id token %+v", c)
	}
	u, err := e.store.IdentityUser(e.ctx(), "corp", "8a6f0d0e-1111-4c1b-9a3b-000000000001")
	if err != nil || u.ID != c.Subject {
		t.Fatalf("identity: %v %v", u, err)
	}
	// Mapped groups and attributes come from the entry.
	groupsOf := func() []string {
		t.Helper()
		ids, err := e.store.UserGroupIDs(e.ctx(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		all, _ := e.store.Groups(e.ctx())
		var names []string
		for _, g := range all {
			if slices.Contains(ids, g.ID) {
				names = append(names, g.Name)
			}
		}
		return names
	}
	if g := groupsOf(); !slices.Equal(g, []string{"admins"}) {
		t.Errorf("groups %v", g)
	}
	if attrs, _ := e.gh.UserAttributes(e.ctx(), u.ID); string(attrs["department"]) != `"R\u0026D"` && string(attrs["department"]) != `"R&D"` {
		t.Errorf("attributes %v", attrs)
	}
	// The session's method is the directory.
	sessions, _ := e.store.UserSessions(e.ctx(), u.ID)
	if len(sessions) != 1 || sessions[0].Upstream != "corp" {
		t.Errorf("sessions %+v", sessions)
	}

	// The DN, uid and email change, and the groups: the entry's ID is the same, so is
	// the account. (The email signs in too.)
	f.remove(aliceDN)
	moved := ldapPerson("uid=alice.smith,ou=people,dc=example,dc=com", "alice.smith", "8a6f0d0e-1111-4c1b-9a3b-000000000001", "alice.smith@example.com", "alice-password", devsDN)
	f.add(moved)
	st, out, a = b.ldapLogin("alice.smith@example.com", "alice-password")
	if st != 200 {
		t.Fatalf("sign-in after the rename %d %v", st, out)
	}
	if c := idtClaims(t, b.finish(out, a).IDToken); c.Subject != u.ID || c.Email != "alice.smith@example.com" {
		t.Errorf("after the rename: %+v", c)
	}
	if g := groupsOf(); !slices.Equal(g, []string{"developers"}) {
		t.Errorf("groups after the change %v", g)
	}
	// A group that isn't mapped is left alone.
	if _, err := e.gh.CreateGroup(e.ctx(), "local-only", "", "", "test"); err != nil {
		t.Fatal(err)
	}
	e.gh.AddGroupMember(e.ctx(), "local-only", u.ID, "test")
	e.browser().ldapLogin("alice.smith", "alice-password")
	if g := groupsOf(); !slices.Equal(g, []string{"developers", "local-only"}) {
		t.Errorf("unmapped group touched: %v", g)
	}

	// The directory owns the password: no change (local accounts are off here: there is no
	// password to change at all; TestLDAPAndLocalAccounts has them on) or reset link.
	sb := e.browser()
	_, out, a = sb.ldapLogin("alice.smith", "alice-password")
	sb.finish(out, a)
	_, acct := sb.account()
	if st, out := sb.call("POST", "/api/v1/account/password", acct.CSRF, map[string]any{"current": "alice-password", "new": "a whole new password"}); st != 404 {
		t.Errorf("password change: %d %v", st, out)
	}
	if st, out := e.admin("POST", "/users/"+u.ID+"/reset-link", nil); st != 409 || out.Error != "directory_account" {
		t.Errorf("reset link: %d %v", st, out)
	}
	if acct.Security.Features.Password {
		t.Errorf("the account page offers a password: %+v", acct.Security.Features)
	}

	// The sign-ins are audited and counted under the directory's ID.
	if evs, _ := e.store.AuditEvents(e.ctx(), "user_created", 10); len(evs) != 1 {
		t.Errorf("user_created events %d", len(evs))
	}
	if m := e.scrape(); !strings.Contains(m, `gatehouse_sign_ins_total{method="corp",realm="default",result="success"}`) ||
		!strings.Contains(m, `gatehouse_directory_operations_total{directory="corp",operation="bind",realm="default",result="success"}`) {
		t.Errorf("metrics:\n%s", m)
	}
}

func TestLDAPRefusals(t *testing.T) {
	t.Parallel()
	f := newFakeLDAP(t)
	f.add(ldapPerson(aliceDN, "alice", "uuid-alice", "alice@example.com", "alice-password"))
	f.add(ldapPerson(bobDN, "bob", "uuid-bob", "bob@example.com", "bob-password"))
	e := ldapEnv(t, f, "")
	b := e.browser()

	if st, out, _ := b.ldapLogin("alice", "wrong"); st != 401 || out.Error != "invalid_credentials" {
		t.Errorf("wrong password: %d %v", st, out)
	}
	// An empty password is never sent as a bind (an unauthenticated bind succeeds).
	before := len(f.binds)
	if st, out, _ := b.ldapLogin("alice", ""); st != 401 || out.Error != "invalid_credentials" {
		t.Errorf("empty password: %d %v", st, out)
	}
	for _, dn := range f.binds[before:] {
		if dn == aliceDN {
			t.Error("an empty password was sent as a bind")
		}
	}
	// Filter injection: what is typed is a value, never filter syntax.
	for _, u := range []string{"*", "alice)(uid=*", "*)(|(objectClass=*", "al*", `alice\29`, "alice\x00", "(uid=bob)", "bob)(|(uid=*"} {
		st, out, _ := b.ldapLogin(u, "bob-password")
		if st != 401 || out.Error != "invalid_credentials" {
			t.Errorf("username %q: %d %v", u, st, out)
		}
		if strings.Contains(u, "\x00") {
			continue // refused before any search
		}
		got := f.lastFilter()
		want := "(&(objectClass=inetOrgPerson)(|(uid=" + u + ")(mail=" + u + ")))"
		if got != want {
			t.Errorf("username %q searched as %s, want %s", u, got, want)
		}
	}
	// A disabled entry doesn't sign in, even with its password.
	f.set(bobDN, "nsAccountLock", "TRUE")
	if st, out, _ := b.ldapLogin("bob", "bob-password"); st != 401 {
		t.Errorf("disabled entry: %d %v", st, out)
	}
	// Two entries for one username: neither signs in.
	f.add(ldapPerson("uid=alice2,ou=people,dc=example,dc=com", "alice2", "uuid-alice2", "alice@example.com", "alice-password"))
	if st, out, _ := b.ldapLogin("alice@example.com", "alice-password"); st != 401 {
		t.Errorf("ambiguous username: %d %v", st, out)
	}

	// Once the account exists, guesses count toward its throttle like a local password's.
	if st, _, _ := b.ldapLogin("alice", "alice-password"); st != 200 {
		t.Fatalf("sign-in %d", st)
	}
	u, _ := e.store.IdentityUser(e.ctx(), "corp", "uuid-alice")
	for range e.cfg.Local.MaxFailedLogins {
		b.ldapLogin("alice", "wrong")
	}
	if st, _, _ := b.ldapLogin("alice", "alice-password"); st != 401 {
		t.Errorf("throttled account signed in: %d", st)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "login_failed", 50); len(evs) == 0 || evs[0].UserID != u.ID {
		t.Errorf("login_failed events %+v", evs)
	}
	// An admin-disabled account stays out.
	e.store.UnlockAccount(e.ctx(), u.ID)
	e.store.SetUserDisabled(e.ctx(), u.ID, true)
	if st, out, _ := e.browser().ldapLogin("alice", "alice-password"); st != 403 || out.Error != "access_denied" {
		t.Errorf("disabled account: %d %v", st, out)
	}
}

// A username the directory doesn't have goes on to local accounts, and a directory that
// can't be reached doesn't stop them.
func TestLDAPAndLocalAccounts(t *testing.T) {
	t.Parallel()
	f := newFakeLDAP(t)
	f.add(ldapPerson(aliceDN, "alice", "uuid-alice", "alice@example.com", "alice-password"))
	e := ldapEnv(t, f, "", accountsYAML)
	b := e.browser()
	b.signup("pat@example.com")
	st, out, a := b.ldapLogin("alice", "alice-password")
	if st != 200 {
		t.Fatalf("directory sign-in: %d %v", st, out)
	}
	b.finish(out, a)
	// With local accounts on, a directory account still gets no password of its own.
	_, acct := b.account()
	if acct.Security.Features.Password {
		t.Errorf("the account page offers a password: %+v", acct.Security.Features)
	}
	if st, out := b.call("POST", "/api/v1/account/password", acct.CSRF, map[string]any{"new": "a whole new password"}); st != 409 || out.Error != "directory_account" {
		t.Errorf("password change: %d %v", st, out)
	}
	f.ln.Close() // the directory goes away
	e.browser().passwordLogin("pat@example.com", strongPW)
	// (The search may still go over a pooled connection; the bind needs a new one.)
	if st, _, _ := b.ldapLogin("alice", "alice-password"); st != 401 && st != 503 {
		t.Errorf("directory down: %d", st)
	}
}

func TestLDAPStartTLS(t *testing.T) {
	t.Parallel()
	f := newFakeLDAP(t)
	f.add(ldapPerson(aliceDN, "alice", "uuid-alice", "alice@example.com", "alice-password"))
	y := fmt.Sprintf(`
ldap:
  - id: corp
    url: ldap://%s
    ca_file: %s
    bind_dn: %s
    bind_password: %s
    users: {base_dn: "ou=people,dc=example,dc=com", filter: (objectClass=inetOrgPerson)}
    attributes: {id: entryUUID}
`, f.addr(), f.caFile, fakeServiceDN, fakeServicePW)
	e := newEnv(t, y)
	if st, out, _ := e.browser().ldapLogin("alice", "alice-password"); st != 200 {
		t.Fatalf("over StartTLS: %d %v", st, out)
	}
	// Without the CA the certificate isn't trusted, and nothing signs in.
	e2 := newEnv(t, strings.Replace(y, "    ca_file: "+f.caFile+"\n", "", 1))
	if st, _, _ := e2.browser().ldapLogin("alice", "alice-password"); st == 200 {
		t.Error("signed in over an untrusted certificate")
	}
}

func TestLDAPSync(t *testing.T) {
	t.Parallel()
	f := newFakeLDAP(t)
	f.add(ldapPerson(aliceDN, "alice", "uuid-alice", "alice@example.com", "alice-password", adminsDN))
	f.add(ldapPerson(bobDN, "bob", "uuid-bob", "bob@example.com", "bob-password"))
	e := ldapEnv(t, f, "    sync: {interval: 1h}\n")
	for _, u := range []string{"alice", "bob"} {
		if st, out, _ := e.browser().ldapLogin(u, u+"-password"); st != 200 {
			t.Fatalf("%s: %d %v", u, st, out)
		}
	}
	alice, _ := e.store.IdentityUser(e.ctx(), "corp", "uuid-alice")
	bob, _ := e.store.IdentityUser(e.ctx(), "corp", "uuid-bob")

	// The first run is due; a second isn't (another instance's loop would skip it too).
	if _, err := e.gh.SyncDirectory(e.ctx(), "corp", false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.gh.SyncDirectory(e.ctx(), "corp", false); err != errNotDue {
		t.Errorf("second run: %v", err)
	}
	// While one instance holds the claim, no other runs it, even when asked.
	run, _ := e.store.ClaimJob(e.ctx(), syncJob("corp"), 0, syncLease, true)
	if st, out := e.admin("POST", "/directories/corp/sync", nil); st != 409 {
		t.Errorf("sync while running: %d %v", st, out)
	}
	e.store.FinishJob(e.ctx(), run, nil, nil)

	// Bob leaves, Alice is disabled in the directory, and changes groups.
	f.remove(bobDN)
	f.set(aliceDN, "memberOf", devsDN)
	out := e.mustAdmin(200, "POST", "/directories/corp/sync", nil)
	if res := as[SyncResult](out); res.Disabled != 1 || res.Entries != 1 {
		t.Errorf("sync %+v", res)
	}
	if u, _ := e.store.User(e.ctx(), bob.ID); !u.Disabled {
		t.Error("bob is not disabled")
	}
	ids, _ := e.store.UserGroupIDs(e.ctx(), alice.ID)
	devs, _ := e.store.GroupByName(e.ctx(), "developers")
	if len(ids) != 1 || ids[0] != devs.ID {
		t.Errorf("alice's groups %v", ids)
	}
	f.set(aliceDN, "userAccountControl", "514") // ACCOUNTDISABLE
	e.mustAdmin(200, "POST", "/directories/corp/sync", nil)
	if u, _ := e.store.User(e.ctx(), alice.ID); !u.Disabled {
		t.Error("alice is not disabled")
	}
	// Back in the directory: enabled again. An account an admin disabled stays disabled.
	f.set(aliceDN, "userAccountControl", "512")
	f.add(ldapPerson(bobDN, "bob", "uuid-bob", "bob@example.com", "bob-password"))
	e.mustAdmin(200, "POST", "/directories/corp/sync", nil)
	if u, _ := e.store.User(e.ctx(), alice.ID); u.Disabled {
		t.Error("alice is still disabled")
	}
	e.store.SetUserDisabled(e.ctx(), bob.ID, false)
	e.store.SetUserDisabled(e.ctx(), bob.ID, true) // now by an admin, while present
	e.mustAdmin(200, "POST", "/directories/corp/sync", nil)
	if u, _ := e.store.User(e.ctx(), bob.ID); !u.Disabled {
		t.Error("the sync enabled an account an admin disabled")
	}
	// The directory list shows what the last sync did.
	var synced []DirectoryInfo
	e.mustAdmin(200, "GET", "/directories", nil).into(&synced)
	if len(synced) != 1 || synced[0].Sync.LastResult != "ok" || synced[0].Sync.Running || synced[0].Sync.Last == nil ||
		*synced[0].Sync.Last != (SyncResult{Entries: 2, Users: 2}) || synced[0].SyncSeconds != 3600 ||
		synced[0].Sync.NextRunAt != synced[0].Sync.LastRunAt+3600 {
		t.Errorf("directories after a sync %+v", synced)
	}
	if d := as[adminUserDetail](e.mustAdmin(200, "GET", "/users/"+alice.ID, nil)); d.Directory == nil || d.Directory.Kind != "ldap" || d.Directory.ID != "corp" ||
		len(d.Identities) != 1 || !d.Identities[0].Directory || d.Security.PasswordOwner != "directory_account" {
		t.Errorf("directory user %+v %+v %+v", d.Directory, d.Identities, d.Security)
	}

	// A search that finds nobody changes nothing.
	f.remove(aliceDN)
	f.remove(bobDN)
	if st, out := e.admin("POST", "/directories/corp/sync", nil); st != 502 || out.Error != "sync_failed" {
		t.Errorf("empty directory: %d %v", st, out)
	}
	if u, _ := e.store.User(e.ctx(), alice.ID); u.Disabled {
		t.Error("an empty search disabled alice")
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "directory_sync_failed", 5); len(evs) != 1 {
		t.Errorf("sync failures audited: %d", len(evs))
	}
	var dirs []DirectoryInfo
	e.mustAdmin(200, "GET", "/directories", nil).into(&dirs)
	if len(dirs) != 1 || dirs[0].Users != 2 || dirs[0].Sync.LastResult != "failed" || dirs[0].Sync.LastError == "" || dirs[0].Sync.Last != nil || dirs[0].SyncInterval != "1h0m0s" {
		t.Errorf("directories %+v", dirs)
	}
}

func TestLDAPConfig(t *testing.T) {
	t.Parallel()
	base := `
issuer: https://id.example.com
local: {enabled: false}
passkeys: {enabled: false}
ldap:
  - id: corp
    url: %s
    users: {base_dn: "dc=example,dc=com"}
    attributes: {id: %s}
%s`
	for _, c := range []struct{ url, id, extra, want string }{
		{"ldap://ldap.example.com", "entryUUID", "", ""},
		{"ldaps://ldap.example.com", "objectGUID", "", ""},
		{"ldap://ldap.example.com", "entryUUID", "    insecure: true\n", "loopback"},
		{"ldaps://127.0.0.1", "entryUUID", "    insecure: true\n", "loopback"},
		{"http://ldap.example.com", "entryUUID", "", "url"},
		{"ldap://ldap.example.com", "mail", "", "can change"},
		{"ldap://ldap.example.com", "dn", "", "can change"},
		{"ldap://ldap.example.com", "entryUUID", "    bind_dn: cn=x,dc=example,dc=com\n", "bind_password"},
		{"ldap://ldap.example.com", "entryUUID", "    groups: {map: {\"cn=a,dc=example,dc=com\": a}}\n", "member_of"},
		{"ldap://ldap.example.com", "entryUUID", "    sync: {interval: 1m}\n", "5m"},
	} {
		_, err := config.Parse([]byte(fmt.Sprintf(base, c.url, c.id, c.extra)), t.TempDir())
		if c.want == "" && err != nil {
			t.Errorf("%s %s: %v", c.url, c.id, err)
		}
		if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s %s %q: %v, want %q", c.url, c.id, c.extra, err, c.want)
		}
	}
	// The users filter is checked, and a preset fills in the rest.
	cfg, err := config.Parse([]byte(fmt.Sprintf(base, "ldaps://dc.example.com", "objectGUID", "    preset: active_directory\n")), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.LDAPProvider("corp")
	if l.Users.Filter != "(&(objectCategory=person)(objectClass=user))" || !slices.Equal(l.Users.UsernameAttributes, []string{"sAMAccountName", "userPrincipalName"}) {
		t.Errorf("preset %+v", l.Users)
	}
	if _, err := config.Parse([]byte(fmt.Sprintf(base, "ldaps://dc.example.com", "objectGUID", "    users: {base_dn: \"dc=x\", filter: \"(uid=\"}\n")), t.TempDir()); err == nil {
		t.Error("bad filter accepted")
	}
}

func TestStableID(t *testing.T) {
	// objectGUID {6f9619ff-8b86-d011-b42d-00c04fc964ff} as AD stores it.
	raw := []byte{0xff, 0x19, 0x96, 0x6f, 0x86, 0x8b, 0x11, 0xd0, 0xb4, 0x2d, 0x00, 0xc0, 0x4f, 0xc9, 0x64, 0xff}
	if got := stableID(raw, true); got != "6f9619ff-8b86-d011-b42d-00c04fc964ff" {
		t.Errorf("objectGUID %s", got)
	}
	if got := stableID([]byte("8A6F0D0E-1111"), false); got != "8a6f0d0e-1111" {
		t.Errorf("entryUUID %s", got)
	}
	if got := stableID([]byte{0, 1, 2}, false); got != "000102" {
		t.Errorf("binary %s", got)
	}
	if _, err := cleanUsername(strings.Repeat("a", 300)); err == nil {
		t.Error("long username accepted")
	}
	_ = store.ErrNotFound
}
