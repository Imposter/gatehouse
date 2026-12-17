package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Realms share a database but nothing else: the same provider account or address makes
// separate accounts, and nothing one realm holds is found from another.
func TestRealmsAreIsolated(t *testing.T) {
	base := testStore(t)
	a, b := base.Realm("a"), base.Realm("b")
	ctx := context.Background()
	p := &Profile{Upstream: "google", Subject: "g-1", Email: "x@example.com", EmailVerified: true}
	ua, err := a.LoginIdentity(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	ub, err := b.LoginIdentity(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if ua.ID == ub.ID || ua.Realm != "a" || ub.Realm != "b" {
		t.Fatalf("one provider account in two realms: %+v %+v", ua, ub)
	}
	// Signing in again finds each realm's own account.
	if again, err := b.LoginIdentity(ctx, p); err != nil || again.ID != ub.ID {
		t.Fatalf("second sign-in in b: %v %+v", err, again)
	}
	// Both realms keep the provider's verified address: confirming it in one realm says
	// nothing about the other.
	if ua.Email != "x@example.com" || !ua.EmailVerified || ub.Email != "x@example.com" || !ub.EmailVerified {
		t.Errorf("addresses: %+v %+v", ua, ub)
	}
	// The same address can be a password account in each realm.
	la, err := a.CreateLocalUser(ctx, "local@example.com", "", true)
	if err != nil {
		t.Fatal(err)
	}
	lb, err := b.CreateLocalUser(ctx, "local@example.com", "", true)
	if err != nil {
		t.Fatalf("an address taken in one realm is refused in another: %v", err)
	}
	if err := a.SetPassword(ctx, la.ID, "hash-a"); err != nil {
		t.Fatal(err)
	}
	if err := b.SetPassword(ctx, lb.ID, "hash-b"); err != nil {
		t.Fatalf("a password in one realm blocks the same address in another: %v", err)
	}
	if login, err := b.PasswordLogin(ctx, "local@example.com"); err != nil || login.User.ID != lb.ID || login.Hash != "hash-b" {
		t.Errorf("password sign-in in b found %v %+v", err, login)
	}
	if err := a.SetPassword(ctx, lb.ID, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a set a password on b's user: %v", err)
	}

	// Users.
	if _, err := a.User(ctx, ub.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a found b's user: %v", err)
	}
	if list, _ := a.Users(ctx, ""); len(list) != 2 {
		t.Errorf("a lists %d users, want its own 2", len(list))
	}
	if err := a.SetUserDisabled(ctx, ub.ID, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("a disabled b's user: %v", err)
	}
	if err := a.DeleteUser(ctx, ub.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted b's user: %v", err)
	}
	if err := a.DeleteFactors(ctx, ub.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a reset b's user's factors: %v", err)
	}
	if err := a.LinkIdentity(ctx, ub.ID, &Profile{Upstream: "github", Subject: "gh-1"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a linked a sign-in to b's user: %v", err)
	}

	// Sessions.
	cookie, sess, err := b.CreateSession(ctx, ub.ID, "google", "fed", "ua", "127.0.0.1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.ActiveSession(ctx, cookie, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("b's session cookie works in a: %v", err)
	}
	if _, err := a.SessionByHash(ctx, sess.IDHash); !errors.Is(err, ErrNotFound) {
		t.Errorf("a found b's session: %v", err)
	}
	if ok, _ := a.RevokeSession(ctx, sess.IDHash, ""); ok {
		t.Errorf("a revoked b's session")
	}
	if _, _, err := b.ActiveSession(ctx, cookie, time.Hour); err != nil {
		t.Errorf("b's own session: %v", err)
	}

	// Interactions.
	ixID, _, err := b.CreateInteraction(ctx, "authorize", AuthParams{ClientID: "web"}, "browser", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.PendingInteraction(ctx, ixID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a found b's interaction: %v", err)
	}

	// Codes, grants and refresh tokens.
	code, err := b.CreateCode(ctx, &AuthCode{ClientID: "web", UserID: ub.ID, Scopes: []string{"openid"}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Code(ctx, code); !errors.Is(err, ErrNotFound) {
		t.Errorf("b's code works in a: %v", err)
	}
	c, err := b.Code(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.RedeemCode(ctx, c, "", time.Hour, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("a redeemed b's code: %v", err)
	}
	g, refresh, err := b.RedeemCode(ctx, c, "", time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.RefreshToken(ctx, refresh); !errors.Is(err, ErrNotFound) {
		t.Errorf("b's refresh token works in a: %v", err)
	}
	if _, err := a.Grant(ctx, g.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a found b's grant: %v", err)
	}
	if list, _ := a.Grants(ctx, GrantFilter{All: true}); len(list) != 0 {
		t.Errorf("a lists b's grants: %v", list)
	}
	if ok, _ := a.RevokeGrant(ctx, g.ID, "", "x"); ok {
		t.Errorf("a revoked b's grant")
	}

	// Email links and ceremony state.
	tok, err := b.CreateEmailToken(ctx, lb.ID, "reset", "local@example.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.PeekEmailToken(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Errorf("a saw b's link: %v", err)
	}
	if _, err := a.UseEmailToken(ctx, tok, "reset"); !errors.Is(err, ErrNotFound) {
		t.Errorf("b's link works in a: %v", err)
	}
	if _, err := b.UseEmailToken(ctx, tok, "reset"); err != nil {
		t.Errorf("b's own link: %v", err)
	}
	if err := b.PutChallenge(ctx, "k", ub.ID, "passkey_login", []byte("x"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.TakeChallenge(ctx, "k", "passkey_login"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a took b's challenge: %v", err)
	}
	if _, _, err := b.TakeChallenge(ctx, "k", "passkey_login"); err != nil {
		t.Errorf("b's own challenge: %v", err)
	}

	// Registered clients, and their cap, are per realm.
	if err := b.CreateDCRClientCapped(ctx, &DCRClient{ClientID: "dcr-b", Metadata: json.RawMessage(`{}`)}, 1, "net", "wide"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DCRClient(ctx, "dcr-b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a found b's registered client: %v", err)
	}
	if err := a.CreateDCRClientCapped(ctx, &DCRClient{ClientID: "dcr-a", Metadata: json.RawMessage(`{}`)}, 1, "net", "wide"); err != nil {
		t.Errorf("b's registrations count against a's cap: %v", err)
	}

	// The audit log.
	if err := b.Audit(ctx, &AuditEvent{Event: "login", UserID: ub.ID}); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.AuditEvents(ctx, "", 10); len(list) != 0 {
		t.Errorf("a reads b's audit log: %v", list)
	}
	if list, _ := b.AuditEvents(ctx, "", 10); len(list) != 1 || list[0].Realm != "b" {
		t.Errorf("b's audit log: %v", list)
	}

	// Deleting b's user from b takes their rows, and leaves a's account alone.
	if err := b.DeleteUser(ctx, ub.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.User(ctx, ua.ID); err != nil {
		t.Errorf("a's user went with b's: %v", err)
	}
	if again, err := a.LoginIdentity(ctx, p); err != nil || again.ID != ua.ID {
		t.Errorf("a's sign-in after b's user was deleted: %v %+v", err, again)
	}
}

// Upgrading a legacy database puts everything in realm "default", where the same person
// still reaches the same account, and lets the same provider account into another realm.
func TestLegacyDatabaseGetsRealms(t *testing.T) {
	database := legacyDatabase(t)
	st, err := Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	p := &Profile{Upstream: "google", Subject: "g-123", Email: "old@example.com", EmailVerified: true}
	u, err := st.LoginIdentity(ctx, p)
	if err != nil || u.ID != "u-old" || u.Realm != DefaultRealm {
		t.Fatalf("existing user after the upgrade: %v %+v", err, u)
	}
	other, err := st.Realm("acme").LoginIdentity(ctx, p)
	if err != nil {
		t.Fatalf("the same provider account in another realm: %v", err)
	}
	if other.ID == "u-old" {
		t.Fatal("the other realm got the default realm's account")
	}
	// Still unique within a realm.
	if err := st.db.Exec(`INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at, realm) VALUES ('dup', 'u-old', 'google', 'g-123', '', 1, 1, 'default')`).Error; err == nil {
		t.Error("a duplicate provider sign-in in one realm was accepted")
	}
	if st.kind == SQLite {
		var fk int
		st.db.Raw(`PRAGMA foreign_keys`).Scan(&fk)
		if fk != 1 {
			t.Errorf("foreign_keys is %d after the migration", fk)
		}
		var left []string
		st.db.Raw(`SELECT name FROM sqlite_master WHERE name LIKE '%__009%' OR sql LIKE '%__009%'`).Scan(&left)
		if len(left) > 0 {
			t.Errorf("temporary names left: %v", left)
		}
	}
	for _, idx := range []string{"identities_user", "users_email", "users_realm_upstream_sub", "identities_realm_upstream_sub"} {
		found := false
		for _, n := range indexNames(t, st.db) {
			found = found || n == idx
		}
		if !found {
			t.Errorf("index %s is missing", idx)
		}
	}
	// What references the rebuilt users table still cascades.
	if _, _, err := st.CreateSession(ctx, "u-old", "google", "fed", "ua", "127.0.0.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := st.db.Exec(`DELETE FROM users WHERE id = 'u-old'`).Error; err != nil {
		t.Fatal(err)
	}
	var n int64
	st.db.Raw(`SELECT (SELECT count(*) FROM sessions WHERE user_id = 'u-old') + (SELECT count(*) FROM identities WHERE user_id = 'u-old')`).Scan(&n)
	if n != 0 {
		t.Errorf("%d rows outlived their user after the rebuild", n)
	}
	st.Close()
	if st, err = Open(database); err != nil {
		t.Fatalf("reopening: %v", err)
	}
}
