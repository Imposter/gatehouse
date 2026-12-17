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
func legacyDatabase(t *testing.T) string { return fixtureDatabase(t, "legacy_006") }

// fixtureDatabase builds a database from testdata/<name>_<kind>.sql, with one user signed in
// with Google.
func fixtureDatabase(t *testing.T, name string) string {
	t.Helper()
	database := testDatabase(t)
	kind := SQLite
	if IsPostgresURL(database) {
		kind = Postgres
	}
	raw, err := os.ReadFile("testdata/" + name + "_" + kind + ".sql")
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
	db.Exec(`CREATE TABLE users (id TEXT PRIMARY KEY)`) // (an older Gatehouse always had users)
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

// A database the first GORM version created (no references to users) is repaired by
// migration 007: rows whose user is gone are deleted, every reference is added with its
// cascade, and the tables keep their rows and indexes.
func TestRepairGORMDatabase(t *testing.T) {
	database := fixtureDatabase(t, "gorm_04582cb")
	bare := openBare(t, database)
	// What the bug left: rows of a user deleted before the upgrade, and a live user's rows.
	for _, q := range []string{
		`INSERT INTO sessions (id_hash, user_id, csrf, upstream, auth_time, created_at, last_seen_at, expires_at) VALUES ('s-gone', 'u-gone', 'c', 'local', 1, 1, 1, 9999999999)`,
		`INSERT INTO passwords (user_id, hash, changed_at) VALUES ('u-gone', 'argon-hash', 1)`,
		`INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at) VALUES ('i-gone', 'u-gone', 'google', 'g-gone', 'gone@example.com', 1, 1)`,
		`INSERT INTO grants (id, user_id, client_id, scopes, resource, auth_time, created_at, last_used_at, absolute_expires_at) VALUES ('g-gone', 'u-gone', 'c', 'a', 'r', 1, 1, 1, 9999999999)`,
		`INSERT INTO refresh_tokens (token_hash, grant_id, created_at, expires_at) VALUES ('r-gone', 'g-gone', 1, 9999999999)`,
		`INSERT INTO sessions (id_hash, user_id, csrf, upstream, auth_time, created_at, last_seen_at, expires_at) VALUES ('s-old', 'u-old', 'c', 'google', 1, 1, 1, 9999999999)`,
	} {
		if err := bare.Exec(q).Error; err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	indexesBefore := indexNames(t, bare)
	st, err := Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := r7ForeignKeys(t, st); strings.Join(got, "\n") != strings.Join(r7LegacyFKs, "\n") {
		t.Errorf("references after the repair:\n  %s", strings.Join(got, "\n  "))
	}
	after := map[string]bool{}
	for _, n := range indexNames(t, st.db) {
		after[n] = true
	}
	// Migration 009 makes the provider sign-in unique per realm, under a new name.
	renamed := map[string]string{"users_upstream_upstream_sub": "users_realm_upstream_sub", "identities_upstream_upstream_sub": "identities_realm_upstream_sub"}
	for _, n := range append(indexesBefore, "email_tokens_user") {
		if r, ok := renamed[n]; ok {
			n = r
		}
		if !after[n] {
			t.Errorf("index %s is missing after the migrations", n)
		}
	}
	if left := r7Left(t, st, "u-gone"); len(left) > 0 {
		t.Errorf("rows of a deleted user survived the repair: %v", left)
	}
	var n int64
	st.db.Table("sessions").Where("user_id = ?", "u-old").Count(&n)
	if n != 1 {
		t.Fatalf("a live user's session was lost: %d", n)
	}
	// The references cascade now, even without the store's own deletes.
	if err := st.db.Exec(`DELETE FROM users WHERE id = 'u-old'`).Error; err != nil {
		t.Fatal(err)
	}
	if left := r7Left(t, st, "u-old"); len(left) > 0 {
		t.Errorf("no cascade after the repair: %v", left)
	}
	// The migration is recorded, so reopening changes nothing.
	st.Close()
	if st, err = Open(database); err != nil {
		t.Fatalf("reopening: %v", err)
	}
}

// The legacy schema already has the references: migration 007 leaves it as it is.
func TestLegacyReferencesKept(t *testing.T) {
	st, err := Open(legacyDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := r7ForeignKeys(t, st); strings.Join(got, "\n") != strings.Join(r7LegacyFKs, "\n") {
		t.Errorf("references:\n  %s", strings.Join(got, "\n  "))
	}
}

// indexNames lists the index names of the current schema, sorted.
func indexNames(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	var names []string
	q := `SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name`
	if db.Dialector.Name() == Postgres {
		q = `SELECT indexname FROM pg_indexes WHERE schemaname = current_schema() ORDER BY indexname`
	}
	if err := db.Raw(q).Scan(&names).Error; err != nil {
		t.Fatal(err)
	}
	return names
}

// A schema_migrations table of another program sharing the database (golang-migrate's
// shape here) is not taken for Gatehouse's own.
func TestOtherProgramsMigrationsTable(t *testing.T) {
	database := testDatabase(t)
	if err := openBare(t, database).Exec(`CREATE TABLE schema_migrations (version BIGINT PRIMARY KEY, dirty BOOLEAN NOT NULL)`).Error; err != nil {
		t.Fatal(err)
	}
	st, err := Open(database)
	if err != nil {
		t.Fatalf("a fresh database beside another program's migrations: %v", err)
	}
	st.Close()
}

// Instances started together on an empty database all start: one creates the schema, the
// others wait for it.
func TestConcurrentFirstStart(t *testing.T) {
	database := testDatabase(t)
	errs := make(chan error, 4)
	for i := 0; i < cap(errs); i++ {
		go func() {
			st, err := Open(database)
			if err == nil {
				st.Close()
			}
			errs <- err
		}()
	}
	for i := 0; i < cap(errs); i++ {
		if err := <-errs; err != nil {
			t.Errorf("an instance failed to start: %v", err)
		}
	}
}

// Every index the models declare exists after upgrading a legacy database, as on a fresh one.
func TestLegacyIndexesMatchModels(t *testing.T) {
	st, err := Open(legacyDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, m := range models {
		stmt := &gorm.Statement{DB: st.db}
		if err := stmt.Parse(m); err != nil {
			t.Fatal(err)
		}
		for _, idx := range stmt.Schema.ParseIndexes() {
			if !st.db.Migrator().HasIndex(m, idx.Name) {
				t.Errorf("%s: index %s is missing", stmt.Schema.Table, idx.Name)
			}
		}
	}
}
