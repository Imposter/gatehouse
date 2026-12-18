package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// The admin console's queries stay in their realm, page without gaps, and enforce the
// account rules on an admin's edits.
func TestAdminQueries(t *testing.T) {
	base := testStore(t)
	a, b := base.Realm("a"), base.Realm("b")
	ctx := context.Background()
	var users []*User
	for i := range 5 {
		u, err := a.CreateLocalUser(ctx, fmt.Sprintf("u%d@example.com", i), fmt.Sprintf("User %d", i), false)
		if err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
	}
	other, err := b.CreateLocalUser(ctx, "u0@example.com", "", true)
	if err != nil {
		t.Fatal(err)
	}

	// Pages: every user once, each realm its own.
	seen := map[string]bool{}
	cursor := ""
	for range 10 {
		p, err := a.UsersPage(ctx, UserFilter{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		if p.Total != 5 {
			t.Fatalf("total %d", p.Total)
		}
		for _, u := range p.Users {
			if seen[u.ID] || u.Realm != "a" {
				t.Fatalf("%s twice or from realm %s", u.ID, u.Realm)
			}
			seen[u.ID] = true
		}
		if cursor = p.NextCursor; cursor == "" {
			break
		}
	}
	if len(seen) != 5 {
		t.Errorf("%d users paged", len(seen))
	}
	if _, err := a.UsersPage(ctx, UserFilter{Cursor: "bad"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("bad cursor: %v", err)
	}
	if p, _ := a.UsersPage(ctx, UserFilter{Query: "user 3"}); p.Total != 1 || p.Users[0].ID != users[3].ID {
		t.Errorf("search by name: %+v", p)
	}
	if p, _ := a.UsersPage(ctx, UserFilter{Query: "u_@"}); p.Total != 0 {
		t.Errorf("_ matched as a wildcard: %d", p.Total)
	}
	if p, _ := a.UsersPage(ctx, UserFilter{Status: UserUnverified}); p.Total != 5 {
		t.Errorf("unverified: %d", p.Total)
	}

	// Lockouts and factors, in a batch.
	if _, err := a.RecordLockoutFailure(ctx, users[0].ID, 3, time.Minute, time.Hour); err != nil {
		t.Fatal(err)
	}
	if until, n, _ := a.LockoutState(ctx, users[0].ID); until != 0 || n != 1 {
		t.Errorf("one failure: locked until %d, %d failures", until, n)
	}
	a.RecordLockoutFailure(ctx, users[0].ID, 3, time.Minute, time.Hour)
	a.RecordLockoutFailure(ctx, users[0].ID, 3, time.Minute, time.Hour)
	if until, n, _ := a.LockoutState(ctx, users[0].ID); until <= now() || n != 0 {
		t.Errorf("locked: until %d, %d failures", until, n)
	}
	if p, _ := a.UsersPage(ctx, UserFilter{Status: UserLocked}); p.Total != 1 || p.Users[0].ID != users[0].ID {
		t.Errorf("locked filter: %+v", p)
	}
	a.AddPasskey(ctx, &Passkey{ID: "k1", UserID: users[1].ID, Name: "a"})
	a.AddPasskey(ctx, &Passkey{ID: "k2", UserID: users[1].ID, Name: "b"})
	f, err := a.UsersFactors(ctx, []string{users[0].ID, users[1].ID, users[2].ID})
	if err != nil {
		t.Fatal(err)
	}
	if f[users[0].ID].LockedUntil == 0 || f[users[1].ID].Passkeys != 2 || f[users[2].ID].TOTP || f[users[2].ID].Passkeys != 0 {
		t.Errorf("factors %+v %+v %+v", f[users[0].ID], f[users[1].ID], f[users[2].ID])
	}

	// Edits: a new address is unconfirmed; another account's confirmed address is refused;
	// another realm's user isn't found.
	name, email, yes := "Renamed", "new@example.com", true
	u, err := a.UpdateUser(ctx, users[2].ID, UserChange{Name: &name, Email: &email})
	if err != nil || u.Name != name || u.Email != email || u.EmailVerified || !u.ProfileLocked {
		t.Fatalf("edit: %v %+v", err, u)
	}
	if u, err = a.UpdateUser(ctx, users[2].ID, UserChange{EmailVerified: &yes}); err != nil || !u.EmailVerified {
		t.Fatalf("verify: %v %+v", err, u)
	}
	if _, err := a.UpdateUser(ctx, users[3].ID, UserChange{Email: &email}); !errors.Is(err, ErrConflict) {
		t.Errorf("a confirmed address taken: %v", err)
	}
	// u0's address is confirmed in realm b, and unconfirmed (without a password) in a: it
	// doesn't block the edit, as it wouldn't the user's own change.
	free := "u0@example.com"
	if _, err := a.UpdateUser(ctx, users[3].ID, UserChange{Email: &free, EmailVerified: &yes}); err != nil {
		t.Errorf("an address confirmed only in another realm: %v", err)
	}
	if _, err := a.UpdateUser(ctx, other.ID, UserChange{Name: &name}); !errors.Is(err, ErrNotFound) {
		t.Errorf("another realm's user: %v", err)
	}

	// Sessions: all of one user's, in the realm.
	for range 2 {
		if _, _, err := a.CreateSession(ctx, users[4].ID, "local", "pwd", "", "", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := b.RevokeUserSessions(ctx, users[4].ID); err != nil || n != 0 {
		t.Errorf("revoked from another realm: %d %v", n, err)
	}
	if n, err := a.RevokeUserSessions(ctx, users[4].ID); err != nil || n != 2 {
		t.Errorf("revoked %d %v", n, err)
	}
	if left, _ := a.UserSessions(ctx, users[4].ID); len(left) != 0 {
		t.Errorf("%d sessions left", len(left))
	}

	// Audit counts and filters, per realm.
	t0 := now()
	for _, e := range []*AuditEvent{
		{Event: "login", UserID: users[0].ID, ClientID: "web", IP: "192.0.2.1"},
		{Event: "login", UserID: users[0].ID, ClientID: "web"},
		{Event: "login", UserID: users[1].ID, ClientID: "spa"},
		{Event: "login", TS: t0 - 2*86400, UserID: users[2].ID},
	} {
		if err := a.Audit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	b.Audit(ctx, &AuditEvent{Event: "login", UserID: other.ID})
	if n, u, err := a.CountAudit(ctx, "login", t0-86400); err != nil || n != 3 || u != 2 {
		t.Errorf("counted %d logins by %d users: %v", n, u, err)
	}
	for f, want := range map[AuditFilter]int{
		{ClientID: "web", Limit: 10}:                                 2,
		{IP: "192.0.2.1", Limit: 10}:                                 1,
		{Event: "login", Until: t0 - 86400, Limit: 10}:               1,
		{Event: "login", Since: t0 - 86400, Limit: 10}:               3,
		{Event: "login", UserID: other.ID, Limit: 10}:                0,
		{Event: "login", ClientID: "spa", Since: t0 - 60, Limit: 10}: 1,
	} {
		if got, err := a.AuditPage(ctx, f); err != nil || len(got) != want {
			t.Errorf("%+v: %d events (%v), want %d", f, len(got), err, want)
		}
	}
}
