package store

// Checks from the seventh security review (the GORM store): cascades on a fresh schema,
// deletion that leaves nothing behind, eviction order, zero values, scoped updates, and
// read-then-write logic under concurrency. The concurrency checks mean most on PostgreSQL
// (GATEHOUSE_TEST_POSTGRES); on SQLite the single connection runs everything in order.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// r7ForeignKeys lists "table.column -> table(column) ON DELETE rule" for the open database.

func r7ForeignKeys(t *testing.T, s *Store) []string {
	t.Helper()
	var out []string
	if s.kind == Postgres {
		rows, err := s.db.Raw(`SELECT cl.relname, a.attname, fcl.relname, c.confdeltype
			FROM pg_constraint c JOIN pg_class cl ON cl.oid = c.conrelid JOIN pg_class fcl ON fcl.oid = c.confrelid
			JOIN pg_namespace n ON n.oid = cl.relnamespace
			JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
			WHERE c.contype = 'f' AND n.nspname = current_schema()`).Rows()
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var tbl, col, ref, del string
			rows.Scan(&tbl, &col, &ref, &del)
			out = append(out, fmt.Sprintf("%s.%s -> %s (%s)", tbl, col, ref, map[string]string{"c": "CASCADE", "a": "NO ACTION", "r": "RESTRICT"}[del]))
		}
	} else {
		var tables []string
		s.db.Raw(`SELECT name FROM sqlite_master WHERE type = 'table'`).Scan(&tables)
		for _, tbl := range tables {
			rows, err := s.db.Raw(`SELECT "table", "from", on_delete FROM pragma_foreign_key_list(?)`, tbl).Rows()
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var ref, col, del string
				rows.Scan(&ref, &col, &del)
				out = append(out, fmt.Sprintf("%s.%s -> %s (%s)", tbl, col, ref, del))
			}
			rows.Close()
		}
	}
	sort.Strings(out)
	return out
}

// The legacy schema's cascading references (testdata/legacy_006_*.sql).

var r7LegacyFKs = []string{
	"consents.user_id -> users (CASCADE)",
	"directory_disabled.user_id -> users (CASCADE)", // (migration 029)
	"email_tokens.user_id -> users (CASCADE)",
	"grants.user_id -> users (CASCADE)",
	"group_members.group_id -> user_groups (CASCADE)", // (migration 016)
	"group_members.user_id -> users (CASCADE)",
	"identities.user_id -> users (CASCADE)",
	"login_sources.user_id -> users (CASCADE)",
	"login_throttle.user_id -> users (CASCADE)",
	"org_invites.org_id -> organizations (CASCADE)", // (migration 019)
	"org_members.org_id -> organizations (CASCADE)",
	"org_members.user_id -> users (CASCADE)",
	"passkeys.user_id -> users (CASCADE)",
	"passwords.user_id -> users (CASCADE)",
	"recovery_codes.user_id -> users (CASCADE)",
	"refresh_tokens.grant_id -> grants (CASCADE)",
	"scim_groups.group_id -> user_groups (CASCADE)", // (migration 029)
	"scim_users.user_id -> users (CASCADE)",
	"sessions.user_id -> users (CASCADE)",
	"totp.user_id -> users (CASCADE)",
	"user_attributes.user_id -> users (CASCADE)", // (migration 018)
	"user_roles.user_id -> users (CASCADE)",      // (migration 017)
}

// A fresh database must have every cascading reference the legacy schema had.

func TestFreshSchemaForeignKeys(t *testing.T) {
	s := testStore(t)
	got := r7ForeignKeys(t, s)
	t.Logf("%s foreign keys on a fresh schema:\n  %s", s.kind, strings.Join(got, "\n  "))
	have := map[string]bool{}
	for _, g := range got {
		have[g] = true
	}
	for _, want := range r7LegacyFKs {
		if !have[want] {
			t.Errorf("missing on a fresh %s schema: %s", s.kind, want)
		}
	}
}

func r7Seed(t *testing.T, s *Store) (*User, map[string]string) {
	t.Helper()
	ctx := context.Background()
	u, err := s.CreateLocalUser(ctx, "victim-"+NewID()+"@example.com", "V", true)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.SetPassword(ctx, u.ID, "argon-hash"))
	_, sess, err := s.CreateSession(ctx, u.ID, "local", "pwd", "ua", "192.0.2.1", time.Hour)
	must(err)
	code, err := s.CreateCode(ctx, &AuthCode{ClientID: "c", UserID: u.ID, SessionHash: sess.IDHash, RedirectURI: "https://c/cb", CodeChallenge: "x", Scopes: []string{"a"}, Resource: "r", Nonce: "n", AuthTime: now()}, time.Minute)
	must(err)
	c, err := s.Code(ctx, code)
	must(err)
	_, refresh, err := s.RedeemCode(ctx, c, "", time.Hour, time.Hour)
	must(err)
	_, err = s.CreateCode(ctx, &AuthCode{ClientID: "c", UserID: u.ID, SessionHash: sess.IDHash, RedirectURI: "https://c/cb", CodeChallenge: "x", Scopes: []string{"a"}, Resource: "r", Nonce: "n", AuthTime: now()}, time.Minute)
	must(err)
	must(s.SaveConsent(ctx, u.ID, "c", "r", []string{"a"}))
	must(s.LinkIdentity(ctx, u.ID, &Profile{Upstream: "google", Subject: "sub-" + u.ID, Email: u.Email}))
	must(s.SetTOTP(ctx, u.ID, []byte("enc"), 0))
	must(s.ReplaceRecoveryCodes(ctx, u.ID, []string{"h1", "h2"}))
	must(s.AddPasskey(ctx, &Passkey{ID: "pk-" + u.ID, UserID: u.ID, Name: "k", Credential: []byte("{}")}))
	_, err = s.CreateEmailToken(ctx, u.ID, "reset", u.Email, time.Hour)
	must(err)
	_, err = s.ReserveAttempt(ctx, u.ID, ThrottlePassword, "192.0.2.1", 5, 20, time.Minute)
	must(err)
	_, err = s.RecordFailure(ctx, u.ID, ThrottlePassword, 10)
	must(err)
	must(s.SignedInFrom(ctx, u.ID, "192.0.2.9", false, false))
	return u, map[string]string{"refresh": refresh}
}

var r7OwnedTables = []string{"sessions", "grants", "consents", "identities", "passwords", "totp", "recovery_codes", "passkeys", "email_tokens", "login_throttle", "login_sources", "auth_codes"}

func r7Left(t *testing.T, s *Store, userID string) []string {
	var left []string
	for _, tbl := range r7OwnedTables {
		var n int64
		if err := s.db.Table(tbl).Where("user_id = ?", userID).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			left = append(left, fmt.Sprintf("%s=%d", tbl, n))
		}
	}
	var n int64
	s.db.Raw(`SELECT count(*) FROM refresh_tokens r WHERE NOT EXISTS (SELECT 1 FROM grants g WHERE g.id = r.grant_id)`).Scan(&n)
	if n > 0 {
		left = append(left, fmt.Sprintf("orphan refresh_tokens=%d", n))
	}
	return left
}

// Deleting a user must leave nothing of theirs behind, on a fresh schema.

func TestDeleteUserLeavesNothing(t *testing.T) {
	s := testStore(t)
	u, sec := r7Seed(t, s)
	if err := s.DeleteUser(context.Background(), u.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if left := r7Left(t, s, u.ID); len(left) > 0 {
		t.Errorf("rows left after DeleteUser on %s: %v", s.kind, left)
	}
	if st, err := s.RefreshToken(context.Background(), sec["refresh"]); err == nil {
		t.Errorf("refresh token of a deleted user still resolves (used=%v)", st.Used)
	}
}

// Every column of the fresh schema, for comparing with the legacy SQL by eye.

// At the table's total limit, the registrant's own unused client must be evicted before

// anyone else's (CreateDCRClientCapped's doc comment; the pre-GORM ORDER BY CASE).

func TestDCREvictsRegistrantsOwnFirst(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	old := now() - 2*dcrGrace
	mk := func(id, source string, created int64) {
		if err := s.db.Create(&DCRClient{ClientID: id, Realm: DefaultRealm, Metadata: json.RawMessage(`{}`), CreatedAt: created, Source: source, SourceWide: "w-" + source}).Error; err != nil {
			t.Fatal(err)
		}
	}
	mk("victim-old", "net-victim", old-100) // someone else's, the oldest of all
	mk("mine-newer", "net-me", old)         // the registrant's own, newer
	if err := s.CreateDCRClientCapped(ctx, &DCRClient{ClientID: "mine-new", Metadata: json.RawMessage(`{}`)}, 2, "net-me", "w-net-me"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DCRClient(ctx, "victim-old"); err != nil {
		t.Errorf("another network's client was evicted instead of the registrant's own: %v", err)
	}
	if _, err := s.DCRClient(ctx, "mine-newer"); err == nil {
		t.Errorf("the registrant's own unused client was kept")
	}
}

// r7Par runs fn n times at once and returns how many returned nil, how many returned an

// error matching one of expected, and the other errors.

func r7Par(n int, fn func(i int) error, expected ...error) (ok, refused int, other []error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			err := fn(i)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				ok++
				return
			}
			for _, e := range expected {
				if errors.Is(err, e) {
					refused++
					return
				}
			}
			other = append(other, err)
		}(i)
	}
	close(start)
	wg.Wait()
	return
}

func r7User(t *testing.T, s *Store) *User {
	t.Helper()
	u, err := s.CreateLocalUser(context.Background(), "u-"+NewID()+"@example.com", "U", false)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func r7Sample(errs []error) string {
	if len(errs) == 0 {
		return ""
	}
	return errs[0].Error()
}

func TestConcurrentReserveAttemptSameSource(t *testing.T) {
	s := testStore(t)
	u := r7User(t, s)
	var mu sync.Mutex
	allowed := 0
	_, _, other := r7Par(40, func(i int) error {
		a, err := s.ReserveAttempt(context.Background(), u.ID, ThrottlePassword, "192.0.2.1", 5, 50, time.Minute)
		if err == nil && a.Allowed {
			mu.Lock()
			allowed++
			mu.Unlock()
		}
		return err
	})
	t.Logf("%s: allowed=%d errors=%d %s", s.kind, allowed, len(other), r7Sample(other))
	if allowed > 5 {
		t.Errorf("%d guesses allowed from one source, limit 5", allowed)
	}
	if len(other) > 0 {
		t.Errorf("%d of 40 concurrent guesses failed with an error (first: %v)", len(other), other[0])
	}
}

func TestConcurrentReserveAttemptManySources(t *testing.T) {
	s := testStore(t)
	u := r7User(t, s)
	var mu sync.Mutex
	allowed := 0
	_, _, other := r7Par(40, func(i int) error {
		a, err := s.ReserveAttempt(context.Background(), u.ID, ThrottlePassword, fmt.Sprintf("192.0.2.%d", i), 5, 10, time.Minute)
		if err == nil && a.Allowed {
			mu.Lock()
			allowed++
			mu.Unlock()
		}
		return err
	})
	t.Logf("%s: allowed=%d errors=%d %s", s.kind, allowed, len(other), r7Sample(other))
	if allowed > 10 {
		t.Errorf("%d guesses allowed account-wide, limit 10", allowed)
	}
	if len(other) > 0 {
		t.Errorf("%d of 40 concurrent guesses failed with an error (first: %v)", len(other), other[0])
	}
}

// Sign-ins to different accounts at the same moment must not fail each other.

func TestConcurrentReserveAttemptDifferentUsers(t *testing.T) {
	s := testStore(t)
	users := make([]*User, 60)
	for i := range users {
		users[i] = r7User(t, s)
	}
	for round := 0; round < 3; round++ {
		ok, _, other := r7Par(len(users), func(i int) error {
			_, err := s.ReserveAttempt(context.Background(), users[i].ID, ThrottlePassword, fmt.Sprintf("198.51.100.%d", i), 5, 50, time.Minute)
			return err
		})
		t.Logf("%s round %d: ok=%d errors=%d %s", s.kind, round, ok, len(other), r7Sample(other))
		if len(other) > 0 {
			t.Errorf("round %d: %d of %d sign-ins to different accounts failed (first: %v)", round, len(other), len(users), other[0])
		}
	}
}

func TestConcurrentOneTimeUse(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	u := r7User(t, s)
	const n = 24

	tok, err := s.CreateEmailToken(ctx, u.ID, "reset", u.Email, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ok, refused, other := r7Par(n, func(int) error { _, err := s.UseEmailToken(ctx, tok, "reset"); return err }, ErrNotFound)
	t.Logf("email token: ok=%d refused=%d other=%d %s", ok, refused, len(other), r7Sample(other))
	if ok != 1 || len(other) > 0 {
		t.Errorf("email token: %d redemptions succeeded, %d errors", ok, len(other))
	}

	if err := s.PutChallenge(ctx, "k1", u.ID, "webauthn", []byte("d"), time.Minute); err != nil {
		t.Fatal(err)
	}
	ok, refused, other = r7Par(n, func(int) error { _, _, err := s.TakeChallenge(ctx, "k1", "webauthn"); return err }, ErrNotFound)
	t.Logf("challenge: ok=%d refused=%d other=%d %s", ok, refused, len(other), r7Sample(other))
	if ok != 1 || len(other) > 0 {
		t.Errorf("challenge: %d takes succeeded, %d errors", ok, len(other))
	}

	code, err := s.CreateCode(ctx, &AuthCode{ClientID: "c", UserID: u.ID, SessionHash: "s", RedirectURI: "https://c/cb", CodeChallenge: "x", Scopes: []string{"a"}, Resource: "r", Nonce: "n", AuthTime: now()}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := s.Code(ctx, code)
	var mu sync.Mutex
	var refresh string
	var grant *Grant
	ok, refused, other = r7Par(n, func(int) error {
		g, r, err := s.RedeemCode(ctx, c, "", time.Hour, time.Hour)
		if err == nil {
			mu.Lock()
			refresh, grant = r, g
			mu.Unlock()
		}
		return err
	}, ErrNotFound)
	t.Logf("code: ok=%d refused=%d other=%d %s", ok, refused, len(other), r7Sample(other))
	if ok != 1 || len(other) > 0 {
		t.Fatalf("code: %d redemptions succeeded, %d errors", ok, len(other))
	}
	var grants int64
	s.db.Model(&Grant{}).Where("user_id = ?", u.ID).Count(&grants)
	if grants != 1 {
		t.Errorf("%d grants from one code", grants)
	}

	ok, refused, other = r7Par(n, func(int) error { _, err := s.RotateRefresh(ctx, refresh, grant, time.Hour); return err }, ErrReused)
	t.Logf("refresh: ok=%d refused=%d other=%d %s", ok, refused, len(other), r7Sample(other))
	if ok != 1 || len(other) > 0 {
		t.Errorf("refresh: %d rotations succeeded, %d errors", ok, len(other))
	}
	var live int64
	s.db.Model(&refreshToken{}).Where("grant_id = ? AND used_at IS NULL", grant.ID).Count(&live)
	if live != 1 {
		t.Errorf("%d live refresh tokens in one family", live)
	}

	if err := s.SetTOTP(ctx, u.ID, []byte("enc"), 0); err != nil {
		t.Fatal(err)
	}
	var used int
	r7Par(n, func(int) error {
		b, err := s.UseTOTPStep(ctx, u.ID, 77)
		if b {
			mu.Lock()
			used++
			mu.Unlock()
		}
		return err
	})
	if used != 1 {
		t.Errorf("TOTP step accepted %d times", used)
	}
	s.ReplaceRecoveryCodes(ctx, u.ID, []string{"h"})
	used = 0
	r7Par(n, func(int) error {
		b, err := s.UseRecoveryCode(ctx, u.ID, "h")
		if b {
			mu.Lock()
			used++
			mu.Unlock()
		}
		return err
	})
	if used != 1 {
		t.Errorf("recovery code accepted %d times", used)
	}
}

func TestConcurrentPasswordPerEmail(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	email := normEmail("shared-" + NewID() + "@example.com")
	const n = 16
	users := make([]*User, n)
	for i := range users {
		u, err := s.CreateLocalUser(ctx, email, "U", false)
		if err != nil {
			t.Fatal(err)
		}
		users[i] = u
	}
	ok, refused, other := r7Par(n, func(i int) error { return s.SetPassword(ctx, users[i].ID, "h") }, ErrConflict)
	t.Logf("%s set password: ok=%d refused=%d other=%d %s", s.kind, ok, refused, len(other), r7Sample(other))
	var have int64
	s.db.Raw(`SELECT count(*) FROM passwords p JOIN users u ON u.id = p.user_id WHERE u.email = ?`, email).Scan(&have)
	if have != 1 {
		t.Errorf("%d accounts sign in with a password at one address", have)
	}
	if len(other) > 0 {
		t.Errorf("%d errors (first: %v)", len(other), other[0])
	}

	// Verified sign-ups for one address at once: one account.
	email2 := normEmail("v-" + NewID() + "@example.com")
	ok, refused, other = r7Par(n, func(int) error { _, err := s.CreateLocalUser(ctx, email2, "U", true); return err }, ErrConflict)
	t.Logf("%s verified create: ok=%d refused=%d other=%d %s", s.kind, ok, refused, len(other), r7Sample(other))
	if ok != 1 || len(other) > 0 {
		t.Errorf("%d verified accounts for one address, %d errors", ok, len(other))
	}

	// Accounts with a password moving to one address at once: one gets it.
	email3 := normEmail("m-" + NewID() + "@example.com")
	movers := make([]*User, n)
	for i := range movers {
		movers[i] = r7User(t, s)
		if err := s.SetPassword(ctx, movers[i].ID, "h"); err != nil {
			t.Fatal(err)
		}
	}
	ok, refused, other = r7Par(n, func(i int) error { return s.SetEmail(ctx, movers[i].ID, email3, false) }, ErrConflict)
	t.Logf("%s set email: ok=%d refused=%d other=%d %s", s.kind, ok, refused, len(other), r7Sample(other))
	s.db.Raw(`SELECT count(*) FROM passwords p JOIN users u ON u.id = p.user_id WHERE u.email = ?`, email3).Scan(&have)
	if have != 1 {
		t.Errorf("%d password accounts moved to one address", have)
	}
	if len(other) > 0 {
		t.Errorf("%d errors (first: %v)", len(other), other[0])
	}
}

func TestConcurrentFirstProviderSignIn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	p := &Profile{Upstream: "google", Subject: "sub-" + NewID(), Email: "p@example.com", EmailVerified: true}
	ok, _, other := r7Par(12, func(int) error { _, err := s.LoginIdentity(ctx, p); return err })
	var users int64
	s.db.Model(&User{}).Where("upstream = ? AND upstream_sub = ?", p.Upstream, p.Subject).Count(&users)
	t.Logf("%s first sign-in: ok=%d errors=%d users=%d %s", s.kind, ok, len(other), users, r7Sample(other))
	if users != 1 {
		t.Errorf("%d users for one provider account", users)
	}
	if len(other) > 0 {
		t.Errorf("%d of 12 concurrent first sign-ins failed (first: %v)", len(other), other[0])
	}
}

// A burst of guesses at one account (more than the pool has connections).

func TestBurstReserveAttempt(t *testing.T) {
	s := testStore(t)
	u := r7User(t, s)
	var mu sync.Mutex
	allowed := 0
	begin := time.Now()
	_, _, other := r7Par(200, func(i int) error {
		a, err := s.ReserveAttempt(context.Background(), u.ID, ThrottlePassword, fmt.Sprintf("192.0.%d.%d", i/250, i%250), 5, 1000, time.Minute)
		if err == nil && a.Allowed {
			mu.Lock()
			allowed++
			mu.Unlock()
		}
		return err
	})
	t.Logf("%s: allowed=%d errors=%d in %s %s", s.kind, allowed, len(other), time.Since(begin), r7Sample(other))
	var r loginThrottle
	s.db.Take(&r, "user_id = ? AND source = ?", u.ID, "*")
	if r.FailedCount != allowed {
		t.Errorf("account-wide count %d, but %d guesses were allowed", r.FailedCount, allowed)
	}
	if len(other) > 0 {
		t.Errorf("%d of 200 guesses failed with an error after the retries (first: %v)", len(other), other[0])
	}
}

func TestConcurrentDCRCaps(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	ok, refused, other := r7Par(30, func(i int) error {
		return s.CreateDCRClientCapped(ctx, &DCRClient{ClientID: "dcr_" + NewID(), Metadata: json.RawMessage(`{}`)}, 1000, "203.0.113.7", "203.0.113.0/24")
	}, ErrFull)
	var n int64
	s.db.Model(&DCRClient{}).Where("source = ? AND used_at IS NULL", "203.0.113.7").Count(&n)
	t.Logf("%s dcr one source: ok=%d full=%d errors=%d rows=%d %s", s.kind, ok, refused, len(other), n, r7Sample(other))
	if n > dcrUnusedPerSource {
		t.Errorf("%d unused clients from one network, limit %d", n, dcrUnusedPerSource)
	}
	if len(other) > 0 {
		t.Errorf("%d errors (first: %v)", len(other), other[0])
	}
	// Many networks against a small table.
	ok, refused, other = r7Par(40, func(i int) error {
		return s.CreateDCRClientCapped(ctx, &DCRClient{ClientID: "dcr_" + NewID(), Metadata: json.RawMessage(`{}`)}, 20, fmt.Sprintf("198.51.100.%d", i), fmt.Sprintf("w%d", i))
	}, ErrFull)
	s.db.Model(&DCRClient{}).Count(&n)
	t.Logf("%s dcr many sources: ok=%d full=%d errors=%d rows=%d %s", s.kind, ok, refused, len(other), n, r7Sample(other))
	if n > 20 {
		t.Errorf("%d clients, limit 20", n)
	}
	if len(other) > 0 {
		t.Errorf("%d errors (first: %v)", len(other), other[0])
	}
}

func TestConcurrentRecordFailure(t *testing.T) {
	s := testStore(t)
	u := r7User(t, s)
	var mu sync.Mutex
	alerts := 0
	_, _, other := r7Par(30, func(int) error {
		a, err := s.RecordFailure(context.Background(), u.ID, ThrottlePassword, 10)
		if a {
			mu.Lock()
			alerts++
			mu.Unlock()
		}
		return err
	})
	var r loginThrottle
	s.db.Take(&r, "user_id = ? AND source = ?", u.ID, "day")
	t.Logf("%s: alerts=%d count=%d errors=%d %s", s.kind, alerts, r.FailedCount, len(other), r7Sample(other))
	if alerts != 1 && len(other) == 0 {
		t.Errorf("%d alerts for one day window", alerts)
	}
	if len(other) > 0 {
		t.Errorf("%d of 30 failures not recorded (first: %v)", len(other), other[0])
	}
}

// J1. On a database this version created, deleting a user leaves everything of theirs.

// J1. Someone who deleted an account made with a provider can never sign in with that

// provider again, nor link it to another account.

// J1. Prune removes an abandoned sign-up but keeps its password hash, for good.

// J2. At the table's limit a registration evicts the oldest unused client of anyone,

// though the registrant has an unused client of its own to give up.

// J3. PostgreSQL: while guesses arrive in a burst from many networks, the owner's sign-in

// from a network they have used before is refused with an error (the transaction gives up

// after ten serialization failures), though known networks are meant to pass.

// Errors from opening a PostgreSQL database must not carry the URL's password.

func TestOpenErrorsHideThePassword(t *testing.T) {
	const pw = "S3cretPassw0rd"
	for _, u := range []string{
		"postgres://gh:" + pw + "@127.0.0.1:1/db?sslmode=disable&connect_timeout=2",
		"postgres://gh:" + pw + "@127.0.0.1:notaport/db",
		"postgres://gh:" + pw + "%zz@127.0.0.1/db",
		"postgres://gh:" + pw + "@127.0.0.1:1/db?sslmode=bogus",
		"postgresql://gh:" + pw + "@[::1/db",
	} {
		_, err := Open(u)
		if err == nil {
			t.Errorf("opened %q", strings.ReplaceAll(u, pw, "***"))
			continue
		}
		t.Logf("%s", strings.ReplaceAll(err.Error(), pw, "<<PASSWORD LEAKED>>"))
		if strings.Contains(err.Error(), pw) {
			t.Errorf("the error carries the password")
		}
	}
}

// Zero values (false, 0, "") must be written on updates and upserts, not dropped.

func TestZeroValuesAreWritten(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	u := r7User(t, s)
	// A password upsert resets the old lockout columns.
	if err := s.SetPassword(ctx, u.ID, "h1"); err != nil {
		t.Fatal(err)
	}
	s.db.Model(&password{}).Where("user_id = ?", u.ID).Updates(map[string]any{"failed_count": 7, "locked_until": now() + 999})
	if err := s.SetPassword(ctx, u.ID, "h2"); err != nil {
		t.Fatal(err)
	}
	var p password
	s.db.Take(&p, "user_id = ?", u.ID)
	if p.Hash != "h2" || p.FailedCount != 0 || p.LockedUntil != 0 {
		t.Errorf("password upsert: %+v", p)
	}
	// Disable then enable.
	s.SetUserDisabled(ctx, u.ID, true)
	s.SetUserDisabled(ctx, u.ID, false)
	if x, _ := s.User(ctx, u.ID); x.Disabled {
		t.Errorf("user still disabled")
	}
	// A verified email set back to unverified.
	s.SetEmailVerified(ctx, u.ID)
	if err := s.SetEmail(ctx, u.ID, "new-"+strings.ToLower(NewID())+"@example.com", false); err != nil {
		t.Fatal(err)
	}
	if x, _ := s.User(ctx, u.ID); x.EmailVerified {
		t.Errorf("email_verified not cleared")
	}
	// The provider stops vouching for an address.
	pr := &Profile{Upstream: "google", Subject: "z-" + NewID(), Email: "z@example.com", EmailVerified: true, Name: "N", Picture: "P"}
	s.LoginIdentity(ctx, pr)
	pr.EmailVerified, pr.Name, pr.Picture = false, "", ""
	x, err := s.LoginIdentity(ctx, pr)
	if err != nil || x.EmailVerified || x.Name != "" || x.Picture != "" {
		t.Errorf("provider profile not followed to zero values: %+v %v", x, err)
	}
	// The day window: count and alerted start again when the window ends.
	for i := 0; i < 3; i++ {
		s.RecordFailure(ctx, u.ID, ThrottlePassword, 2)
	}
	s.db.Model(&loginThrottle{}).Where("user_id = ? AND source = ?", u.ID, "day").Update("locked_until", now()-1)
	if alert, _ := s.RecordFailure(ctx, u.ID, ThrottlePassword, 2); alert {
		t.Errorf("alert on the first failure of a new window")
	}
	var r loginThrottle
	s.db.Take(&r, "user_id = ? AND source = ?", u.ID, "day")
	if r.FailedCount != 1 || r.Alerted {
		t.Errorf("day window not reset: %+v", r)
	}
	if alert, _ := s.RecordFailure(ctx, u.ID, ThrottlePassword, 2); !alert {
		t.Errorf("no alert in the new window")
	}
	// A lock resets the count to zero.
	for i := 0; i < 3; i++ {
		s.ReserveAttempt(ctx, u.ID, ThrottlePassword, "n1", 2, 100, time.Minute)
	}
	var src loginThrottle // (a fresh struct: Take adds a filled-in primary key to the WHERE)
	s.db.Take(&src, "user_id = ? AND source = ?", u.ID, "n1")
	if src.FailedCount != 0 || src.LockedUntil <= now() {
		t.Errorf("source lock: %+v", src)
	}
	// TOTP re-enrolment resets the replay step; an empty challenge is stored.
	s.SetTOTP(ctx, u.ID, []byte("a"), 50)
	s.SetTOTP(ctx, u.ID, []byte("b"), 0)
	if ok, _ := s.UseTOTPStep(ctx, u.ID, 10); !ok {
		t.Errorf("last_step not reset on re-enrolment")
	}
	if err := s.PutChallenge(ctx, "empty", "", "k", nil, time.Minute); err != nil {
		t.Errorf("empty challenge: %v", err)
	}
	// An account-kind interaction pending a second factor is cleared.
	_, ix, _ := s.CreateInteraction(ctx, "account", AuthParams{}, "b", time.Minute)
	s.SetInteractionPending(ctx, ix.IDHash, u.ID, "pwd")
	s.RevokeUserGrants(ctx, u.ID, "reset")
	var back Interaction
	s.db.Take(&back, "id_hash = ?", ix.IDHash)
	if back.PendingUserID != "" || back.PendingAMR != "" {
		t.Errorf("pending sign-in not cleared: %+v", back)
	}
}

// Statements that must touch one user's rows touch nobody else's.

func TestUpdatesStayScoped(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	a, _ := r7Seed(t, s)
	b, _ := r7Seed(t, s)
	count := func() map[string]int64 {
		m := map[string]int64{}
		for _, tbl := range r7OwnedTables {
			var n int64
			s.db.Table(tbl).Where("user_id = ?", b.ID).Count(&n)
			m[tbl] = n
		}
		var n int64
		s.db.Model(&Session{}).Where("user_id = ? AND revoked_at IS NULL", b.ID).Count(&n)
		m["live sessions"] = n
		s.db.Model(&Grant{}).Where("user_id = ? AND revoked_at IS NULL", b.ID).Count(&n)
		m["live grants"] = n
		s.db.Model(&AuthCode{}).Where("user_id = ? AND used_at IS NULL", b.ID).Count(&n)
		m["live codes"] = n
		s.db.Model(&emailToken{}).Where("user_id = ? AND used_at IS NULL", b.ID).Count(&n)
		m["live tokens"] = n
		return m
	}
	before := count()
	// Everything destructive, for a, and for empty and odd IDs.
	for _, id := range []string{a.ID, "", "%", "' OR 1=1 --"} {
		s.SetUserDisabled(ctx, id, true)
		s.RevokeOtherSessions(ctx, id, "")
		s.RevokeUserGrants(ctx, id, "x")
		s.RemoveOtherSignIns(ctx, id)
		s.AttemptSucceeded(ctx, id)
		s.RemovePassword(ctx, id)
		s.DeleteRecoveryCodes(ctx, id)
		s.DeleteTOTP(ctx, id)
		s.CreateEmailToken(ctx, a.ID, "reset", "", time.Hour)
		s.RevokeSession(ctx, "", id)
		s.RevokeGrant(ctx, "", id, "x")
		s.DeletePasskey(ctx, id, "")
		s.UnlinkIdentity(ctx, id, "")
		s.ForgetConsent(ctx, id, "", "")
		s.SignedInFrom(ctx, a.ID, "192.0.2.77", true, true)
		s.DeleteUser(ctx, id)
	}
	after := count()
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s of another user: %d before, %d after", k, v, after[k])
		}
	}
	if x, err := s.User(ctx, b.ID); err != nil || x.Disabled || x.Upstream != "local" {
		t.Errorf("other user changed: %+v %v", x, err)
	}
}

// Someone who deleted an account made with a provider can sign in with it again (a new
// account) and link it elsewhere: nothing of the old account holds on to it.
func TestDeletedProviderAccountCanReturn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	p := &Profile{Upstream: "google", Subject: "g-" + NewID(), Email: "back@example.com", EmailVerified: true}
	u, err := s.LoginIdentity(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	again, err := s.LoginIdentity(ctx, p)
	if err != nil || again.ID == u.ID {
		t.Fatalf("signing in again after deleting the account: %v %+v", err, again)
	}
	if err := s.DeleteUser(ctx, again.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkIdentity(ctx, r7User(t, s).ID, p); err != nil {
		t.Errorf("linking the provider account after deleting its user: %v", err)
	}
}

// Prune takes everything of an abandoned sign-up with it, the password first of all.
func TestPruneLeavesNothingOfASignup(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	u := r7User(t, s)
	if err := s.SetPassword(ctx, u.ID, "argon-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEmailToken(ctx, u.ID, "verify", u.Email, time.Hour); err != nil {
		t.Fatal(err)
	}
	s.db.Model(&User{}).Where("id = ?", u.ID).Update("created_at", now()-90*86400)
	if err := s.Prune(ctx, PruneOptions{UnverifiedAfter: 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.User(ctx, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sign-up not pruned: %v", err)
	}
	if left := r7Left(t, s, u.ID); len(left) > 0 {
		t.Errorf("left after pruning: %v", left)
	}
}

// While guesses arrive in a burst from many networks, the owner's sign-ins from a network
// they have used before still go through (on PostgreSQL, guesses at one account queue on
// its lock rather than running out of retries).
func TestBurstGuessesLeaveOwnerSignIn(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	u := r7User(t, s)
	if err := s.SignedInFrom(ctx, u.ID, "home", false, false); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var guessErrs sync.Map
	for w := 0; w < 64; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := s.ReserveAttempt(ctx, u.ID, ThrottlePassword, fmt.Sprintf("net-%d-%d", w, i), 5, 1_000_000, time.Minute); err != nil {
					guessErrs.Store(err.Error(), true)
				}
			}
		}(w)
	}
	time.Sleep(100 * time.Millisecond)
	for i := 0; i < 30; i++ {
		a, err := s.ReserveAttempt(ctx, u.ID, ThrottlePassword, "home", 1000, 1_000_000, time.Minute)
		if err != nil || !a.Allowed {
			t.Errorf("owner's sign-in %d refused: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
	guessErrs.Range(func(k, _ any) bool { t.Errorf("a guess failed with an error: %v", k); return false })
}
