package migrate

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// Runs when GATEHOUSE_TEST_POSTGRES is a connection URL for an empty, throwaway database,
// for example postgres://postgres:test@localhost:5432/gatehouse_test?sslmode=disable.
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("GATEHOUSE_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("GATEHOUSE_TEST_POSTGRES not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	// Start clean, then build the first version, add data, and upgrade: the same path an
	// existing installation takes.
	if _, err := db.ExecContext(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if err := UpTo(ctx, db, Postgres, "001_init"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, upstream, upstream_sub, email, email_verified, created_at, last_login_at)
		VALUES ('u1', 'google', 'g-1', 'a@example.com', true, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if err := Up(ctx, db, Postgres); err != nil {
		t.Fatal(err)
	}
	if err := Up(ctx, db, Postgres); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identities WHERE user_id = 'u1' AND upstream = 'google'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("identity copied in 002: %d %v", n, err)
	}
	rows, err := db.QueryContext(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		tables = append(tables, s)
	}
	rows.Close()
	want := []string{"audit", "auth_codes", "challenges", "cimd_cache", "consents", "dcr_clients", "email_tokens", "grants",
		"identities", "interactions", "login_sources", "login_throttle", "passkeys", "passwords", "recovery_codes", "refresh_tokens",
		"schema_migrations", "sessions", "totp", "users"}
	if !slices.Equal(tables, want) {
		t.Errorf("tables %v", tables)
	}
	// Defaults, the identity column and cascading deletes work.
	if _, err := db.ExecContext(ctx, `INSERT INTO audit (ts, event) VALUES (1, 'x')`); err != nil {
		t.Error(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO totp (user_id, secret, created_at) VALUES ('u1', '\x00ff'::bytea, 1)`); err != nil {
		t.Error(err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = 'u1'`); err != nil {
		t.Error(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM identities`).Scan(&n); err != nil || n != 0 {
		t.Errorf("cascade: %d %v", n, err)
	}
}
