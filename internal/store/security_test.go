package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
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
