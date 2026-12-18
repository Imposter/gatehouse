// Package storetest opens a fresh store for a test: a SQLite file in the test's temporary
// directory, or, when GATEHOUSE_TEST_POSTGRES is set to a PostgreSQL URL, a schema of its
// own in that database (dropped when the test ends). Run the suites against PostgreSQL with
//
//	GATEHOUSE_TEST_POSTGRES='postgres://postgres:test@127.0.0.1:55432/gatehouse_test?sslmode=disable' go test ./...
package storetest

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/store"
)

// Env names the PostgreSQL URL the tests use, if any.
const Env = "GATEHOUSE_TEST_POSTGRES"

// Postgres reports whether the tests run against PostgreSQL.
func Postgres() bool { return os.Getenv(Env) != "" }

// Database returns a database setting for a new, empty database: a file in dir, or a
// PostgreSQL URL whose search_path is a schema made for this test.
func Database(t testing.TB, dir string) string {
	t.Helper()
	base := os.Getenv(Env)
	if base == "" {
		return filepath.Join(dir, "gh.db")
	}
	schema := "t_" + strings.ToLower(strings.NewReplacer("-", "_", "=", "_").Replace(store.NewID()))
	admin, err := store.Open(base)
	if err != nil {
		t.Fatalf("storetest: %v", err)
	}
	if err := admin.DB().Exec(`CREATE SCHEMA ` + schema).Error; err != nil {
		t.Fatalf("storetest: %v", err)
	}
	admin.Close()
	t.Cleanup(func() {
		if admin, err := store.Open(base); err == nil {
			admin.DB().Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
			admin.Close()
		}
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("storetest: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// Open opens a store on a new, empty database and closes it when the test ends.
func Open(t testing.TB) *store.Store {
	t.Helper()
	s, err := store.Open(Database(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
