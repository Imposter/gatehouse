package store

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testStore opens a fresh store: SQLite in a temporary directory, or a schema of its own in
// the PostgreSQL database GATEHOUSE_TEST_POSTGRES names (as storetest does; this package's
// own tests can't import storetest).
func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(testDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func testDatabase(t *testing.T) string {
	t.Helper()
	base := os.Getenv("GATEHOUSE_TEST_POSTGRES")
	if base == "" {
		return filepath.Join(t.TempDir(), "t.db")
	}
	schema := "t_" + strings.ToLower(strings.NewReplacer("-", "_").Replace(NewID()))
	admin, err := Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if err := admin.db.Exec(`CREATE SCHEMA ` + schema).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if admin, err := Open(base); err == nil {
			admin.db.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
			admin.Close()
		}
	})
	u, _ := url.Parse(base)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}
