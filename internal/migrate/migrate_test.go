package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func openSQLite(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "t.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

// describe lists everything about a SQLite schema that matters: columns (type, NOT NULL,
// default, primary key position), indexes (and whether unique), and foreign keys.
func describe(t *testing.T, db *sql.DB) []string {
	t.Helper()
	var out []string
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	q := func(query string, n int) [][]any {
		r, err := db.Query(query)
		if err != nil {
			t.Fatal(query, err)
		}
		defer r.Close()
		var res [][]any
		for r.Next() {
			vals := make([]any, n)
			ptrs := make([]any, n)
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			res = append(res, vals)
		}
		return res
	}
	for _, tb := range tables {
		for _, c := range q(`SELECT name, type, "notnull", dflt_value, pk FROM pragma_table_info('`+tb+`')`, 5) {
			out = append(out, fmt.Sprintf("%s col %v", tb, c))
		}
		for _, ix := range q(`SELECT name, "unique", origin FROM pragma_index_list('`+tb+`')`, 3) {
			name := fmt.Sprint(ix[0])
			if strings.HasPrefix(name, "sqlite_autoindex_") { // unnamed: describe by columns
				name = "auto"
			}
			var cols []string
			for _, c := range q(`SELECT name FROM pragma_index_info('`+fmt.Sprint(ix[0])+`')`, 1) {
				cols = append(cols, fmt.Sprint(c[0]))
			}
			out = append(out, fmt.Sprintf("%s index %s unique=%v origin=%v %v", tb, name, ix[1], ix[2], cols))
		}
		for _, fk := range q(`SELECT "table", "from", "to", on_delete FROM pragma_foreign_key_list('`+tb+`')`, 4) {
			out = append(out, fmt.Sprintf("%s fk %v", tb, fk))
		}
	}
	slices.Sort(out)
	return out
}

// The Go migrations build exactly the schema the SQL files they replaced did.
func TestSQLiteMatchesLegacySQL(t *testing.T) {
	legacy := openSQLite(t)
	files, _ := filepath.Glob("testdata/legacy/*.sql")
	slices.Sort(files)
	for _, f := range files {
		body, _ := os.ReadFile(f)
		if _, err := legacy.Exec(string(body)); err != nil {
			t.Fatal(f, err)
		}
	}
	fresh := openSQLite(t)
	if err := UpTo(context.Background(), fresh, SQLite, "003_security"); err != nil { // the last SQL file
		t.Fatal(err)
	}
	want, got := describe(t, legacy), describe(t, fresh)
	if !slices.Equal(want, got) {
		for _, l := range want {
			if !slices.Contains(got, l) {
				t.Errorf("missing: %s", l)
			}
		}
		for _, l := range got {
			if !slices.Contains(want, l) {
				t.Errorf("extra:   %s", l)
			}
		}
	}
}

// A database created by the SQL files (with their version records) is left alone, and a
// partly migrated one is finished.
func TestExistingDatabasesKeepTheirVersions(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)
	if err := UpTo(ctx, db, SQLite, "002_accounts"); err != nil {
		t.Fatal(err)
	}
	if err := Up(ctx, db, SQLite); err != nil {
		t.Fatal(err)
	}
	if err := Up(ctx, db, SQLite); err != nil { // idempotent
		t.Fatal(err)
	}
	var versions []string
	rows, _ := db.Query(`SELECT version FROM schema_migrations ORDER BY version`)
	for rows.Next() {
		var v string
		rows.Scan(&v)
		versions = append(versions, v)
	}
	rows.Close()
	var all []string
	for _, m := range All {
		all = append(all, m.Version)
	}
	if !slices.Equal(versions, all) {
		t.Errorf("versions %v", versions)
	}
}

func TestVersionsAreOrderedAndUnique(t *testing.T) {
	for i := 1; i < len(All); i++ {
		if All[i].Version <= All[i-1].Version {
			t.Errorf("%s comes after %s", All[i].Version, All[i-1].Version)
		}
	}
}
