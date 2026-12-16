package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Review 3, R1: an account keeps only its most recent known networks.
func TestKnownSourcesCapped(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	u, err := s.CreateLocalUser(ctx, "a@example.com", "", true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxKnownSources + 3 {
		if err := s.SignedInFrom(ctx, u.ID, fmt.Sprintf("192.0.2.%d", i), false, false); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM login_sources WHERE user_id = ?`, u.ID).Scan(&n); err != nil || n != maxKnownSources {
		t.Errorf("%d known networks kept (%v)", n, err)
	}
	if err := s.RevokeUserGrants(ctx, u.ID, "password_reset"); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM login_sources WHERE user_id = ?`, u.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d known networks after a reset", n)
	}
}

func openDCR(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// Review 4, F5: a slow flood from one /56 can't hold the registration table: it is held to
// its wider network's share, and newcomers who go on to use their client get in.
func TestDCRFloodFromOneAllocation(t *testing.T) {
	s := openDCR(t)
	ctx := context.Background()
	const max = 50
	reg := func(src, wide string) (string, error) {
		c := &DCRClient{ClientID: NewID(), Metadata: []byte(`{}`)}
		return c.ClientID, s.CreateDCRClientCapped(ctx, c, max, src, wide)
	}
	nets := make([]string, 12)
	for i := range nets {
		nets[i] = fmt.Sprintf("2001:db8:0:%x::/64", i) // twelve /64s of one /56
	}
	tries, won := 0, 0
	for sec := range 3 * 3600 {
		s.db.Exec(`UPDATE dcr_clients SET created_at = created_at - 1`)
		if sec%300 == 0 { // a legitimate client every 5 minutes, which completes its sign-in
			tries++
			id, err := reg(fmt.Sprintf("203.0.113.%d", tries), fmt.Sprintf("203.0.113.%d", tries))
			if err == nil {
				won++
				s.DCRClientUsed(ctx, id)
			} else if !errors.Is(err, ErrFull) {
				t.Fatal(err)
			}
		}
		for i := range 3 { // the attacker, as fast as the rate limits allow
			reg(nets[(sec*3+i)%len(nets)], "2001:db8::/48")
		}
	}
	var attacker int
	s.db.QueryRow(`SELECT count(*) FROM dcr_clients WHERE source_wide = '2001:db8::/48'`).Scan(&attacker)
	if won != tries {
		t.Errorf("newcomers registered %d of %d times", won, tries)
	}
	if attacker > dcrUnusedPerWide {
		t.Errorf("one /48 holds %d clients", attacker)
	}
}

// Review 4, F6: abandoned registrations past their grace make room for their own network.
func TestDCRAbandonedRegistrationsReplaced(t *testing.T) {
	s := openDCR(t)
	ctx := context.Background()
	reg := func() error {
		return s.CreateDCRClientCapped(ctx, &DCRClient{ClientID: NewID(), Metadata: []byte(`{}`)}, 50, "203.0.113.10", "203.0.113.10")
	}
	for range dcrUnusedPerSource {
		if err := reg(); err != nil {
			t.Fatal(err)
		}
	}
	if err := reg(); !errors.Is(err, ErrFull) {
		t.Errorf("sixth within the grace: %v", err)
	}
	s.db.Exec(`UPDATE dcr_clients SET created_at = created_at - 3600`)
	if err := reg(); err != nil {
		t.Errorf("an hour later: %v", err)
	}
	var n int
	s.db.QueryRow(`SELECT count(*) FROM dcr_clients`).Scan(&n)
	if n != dcrUnusedPerSource {
		t.Errorf("%d clients, want %d", n, dcrUnusedPerSource)
	}
}

// Review 4, F4: a right code that is the last of the budget doesn't lock the second step.
func TestRightGuessAtLimitDoesNotLock(t *testing.T) {
	s := openDCR(t)
	ctx := context.Background()
	u, err := s.CreateLocalUser(ctx, "a@example.com", "", true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if a, _ := s.ReserveAttempt(ctx, u.ID, ThrottleCode, fmt.Sprintf("10.0.0.%d", i), 5, 5, 15*time.Minute); !a.Allowed {
			t.Fatalf("guess %d refused", i)
		}
	}
	a, _ := s.ReserveAttempt(ctx, u.ID, ThrottleCode, "198.51.100.1", 5, 5, 15*time.Minute)
	if !a.Allowed || a.AccountLocked {
		t.Fatalf("owner's guess: %+v", a)
	}
	s.SignedInFrom(ctx, u.ID, "198.51.100.1", true, true)
	if next, _ := s.ReserveAttempt(ctx, u.ID, ThrottleCode, "198.51.100.1", 5, 5, 15*time.Minute); !next.Allowed {
		t.Errorf("owner's next sign-in: %+v", next)
	}
	// That one is still being checked, so the budget is spent: the next request starts the lock.
	if a, _ := s.ReserveAttempt(ctx, u.ID, ThrottleCode, "10.0.1.2", 5, 5, 15*time.Minute); a.Allowed || !a.AccountLocked {
		t.Errorf("past the limit: %+v", a)
	}
	if a, _ := s.ReserveAttempt(ctx, u.ID, ThrottleCode, "198.51.100.1", 5, 5, 15*time.Minute); a.Allowed {
		t.Errorf("while locked: %+v", a)
	}
}

// Review 5, G3: registrations from many addresses never evict a client inside its grace.
func TestDCRInGraceNeverEvicted(t *testing.T) {
	s := openDCR(t)
	ctx := context.Background()
	office := &DCRClient{ClientID: NewID(), Metadata: []byte(`{}`)}
	if err := s.CreateDCRClientCapped(ctx, office, 10, "192.0.2.1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	for i := range 30 {
		src := fmt.Sprintf("203.0.113.%d", i+1)
		s.CreateDCRClientCapped(ctx, &DCRClient{ClientID: NewID(), Metadata: []byte(`{}`)}, 10, src, src)
	}
	if _, err := s.DCRClient(ctx, office.ClientID); err != nil {
		t.Error("a client inside its grace was evicted")
	}
}
