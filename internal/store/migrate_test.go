package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// A database created before local accounts existed keeps its users: each one's provider
// sign-in becomes a linked identity, so the same person reaches the same account.
func TestMigrateExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	init, _ := migrations.ReadFile("migrations/001_init.sql")
	if _, err := raw.Exec(string(init)); err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`,
		`INSERT INTO schema_migrations VALUES ('001_init', 1)`,
		`INSERT INTO users (id, upstream, upstream_sub, email, email_verified, name, created_at, last_login_at)
		 VALUES ('u-old', 'google', 'g-123', 'old@example.com', 1, 'Old User', 1, 1)`,
	}
	for _, q := range stmts {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	raw.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	u, err := st.LoginIdentity(ctx, &Profile{Upstream: "google", Subject: "g-123", Email: "old@example.com", EmailVerified: true})
	if err != nil || u.ID != "u-old" {
		t.Fatalf("existing user not found after migration: %v %+v", err, u)
	}
	ids, err := st.Identities(ctx, "u-old")
	if err != nil || len(ids) != 1 {
		t.Errorf("identities %v %v", ids, err)
	}
	// A different provider account with the same email is a new user, not a merge.
	other, err := st.LoginIdentity(ctx, &Profile{Upstream: "github", Subject: "gh-9", Email: "old@example.com", EmailVerified: true})
	if err != nil || other.ID == "u-old" {
		t.Errorf("accounts were merged by email: %v %+v", err, other)
	}
}
