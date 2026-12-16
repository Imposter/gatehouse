package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

// legacyDatabase builds a database as the earlier hand-written migrations left it at
// version 006 (testdata/legacy_006_*.sql), with one user signed in with Google.
func legacyDatabase(t *testing.T) string {
	t.Helper()
	database := testDatabase(t)
	kind := SQLite
	if IsPostgresURL(database) {
		kind = Postgres
	}
	raw, err := os.ReadFile("testdata/legacy_006_" + kind + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	// Open the bare database without migrating, through the same dialectors.
	db := openBare(t, database)
	for _, stmt := range strings.Split(string(raw), ";\n") {
		if stmt = strings.TrimSpace(stmt); stmt == "" || strings.HasPrefix(stmt, "--") && !strings.Contains(stmt, "\n") {
			continue
		}
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatalf("%v\n%s", err, stmt)
		}
	}
	for _, q := range []string{
		`INSERT INTO users (id, upstream, upstream_sub, email, email_verified, name, created_at, last_login_at) VALUES ('u-old', 'google', 'g-123', 'old@example.com', ?, 'Old User', 1, 1)`,
		`INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at) VALUES ('i-old', 'u-old', 'google', 'g-123', 'old@example.com', 1, 1)`,
	} {
		args := []any{}
		if strings.Contains(q, "?") {
			args = append(args, true)
		}
		if err := db.Exec(q, args...).Error; err != nil {
			t.Fatal(err)
		}
	}
	return database
}

// openBare opens a database without running migrations (to set up old states).
func openBare(t *testing.T, database string) *gorm.DB {
	t.Helper()
	s, err := open(database, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s.db
}

// A database the earlier migrations built is adopted as it is: its users, identities and
// cascades keep working, and the same person reaches the same account.
func TestAdoptLegacyDatabase(t *testing.T) {
	database := legacyDatabase(t)
	st, err := Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	u, err := st.LoginIdentity(ctx, &Profile{Upstream: "google", Subject: "g-123", Email: "old@example.com", EmailVerified: true})
	if err != nil || u.ID != "u-old" {
		t.Fatalf("existing user not found after the upgrade: %v %+v", err, u)
	}
	// A different provider account with the same email is a new user, not a merge.
	other, err := st.LoginIdentity(ctx, &Profile{Upstream: "github", Subject: "gh-9", Email: "old@example.com", EmailVerified: true})
	if err != nil || other.ID == "u-old" {
		t.Errorf("accounts were merged by email: %v %+v", err, other)
	}
	// Deleting a user still cascades to what belongs to them (the legacy foreign keys).
	if _, _, err := st.CreateSession(ctx, "u-old", "google", "fed", "ua", "127.0.0.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteUser(ctx, "u-old"); err != nil {
		t.Fatal(err)
	}
	var n int64
	st.db.Model(&Session{}).Where("user_id = ?", "u-old").Count(&n)
	if n != 0 {
		t.Errorf("%d sessions outlived their user", n)
	}
	// Opening again changes nothing.
	st.Close()
	if st, err = Open(database); err != nil {
		t.Fatalf("reopening: %v", err)
	}
}

// Every column the models use exists in a legacy database, so the code reads and writes
// such a database correctly. (A model change without a migration fails here.)
func TestModelsMatchLegacySchema(t *testing.T) {
	st, err := Open(legacyDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mg := st.db.Migrator()
	for _, m := range models {
		stmt := &gorm.Statement{DB: st.db}
		if err := stmt.Parse(m); err != nil {
			t.Fatal(err)
		}
		if !mg.HasTable(stmt.Schema.Table) {
			t.Errorf("table %s is missing", stmt.Schema.Table)
			continue
		}
		for _, f := range stmt.Schema.Fields {
			if f.DBName != "" && !mg.HasColumn(m, f.DBName) {
				t.Errorf("%s.%s is missing", stmt.Schema.Table, f.DBName)
			}
		}
	}
}

// A database at an older legacy version is refused with a clear message, not half-adopted.
func TestRefuseOlderLegacyDatabase(t *testing.T) {
	database := testDatabase(t)
	db := openBare(t, database)
	db.Exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at BIGINT NOT NULL)`)
	db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES ('004_known_sources', 1)`)
	if _, err := Open(database); err == nil || !strings.Contains(err.Error(), legacyVersion) {
		t.Errorf("an older legacy database was opened: %v", err)
	}
}

// A fresh database gets the whole schema from the models and every migration recorded.
func TestFreshDatabase(t *testing.T) {
	st := testStore(t)
	mg := st.db.Migrator()
	for _, m := range models {
		if !mg.HasTable(m) {
			t.Errorf("%T has no table", m)
		}
	}
	var ids []string
	st.db.Table(versionTable).Pluck("id", &ids)
	if len(ids) != 1+len(migrations) || ids[0] != "SCHEMA_INIT" {
		t.Errorf("recorded migrations %v", ids)
	}
}
