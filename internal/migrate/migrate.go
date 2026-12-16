// Package migrate defines Gatehouse's database schema as code: each migration is a list of
// portable operations (create a table, add a column, ...) that a Dialect turns into SQL for
// one database system. The same migrations build the schema on SQLite (the default) and on
// PostgreSQL, and further dialects only need to say how to spell column types.
//
// Applied versions are recorded in schema_migrations. The versions match the SQL files
// Gatehouse used before ("001_init", ...), so existing databases carry on where they were.
package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Type is a portable column type.
type Type int

const (
	Text  Type = iota // strings, JSON documents
	Int               // 64-bit integers, Unix times
	Bool              // true/false
	Bytes             // binary data
)

// Dialect spells SQL for one database system.
type Dialect interface {
	Name() string
	// ColumnType is the SQL type for t.
	ColumnType(t Type) string
	// Literal renders a default value of type t (0/1 or false/true for Bool, and so on).
	Literal(t Type, v any) string
	// AutoIncrementPK is the full definition of an auto-numbered integer primary key column.
	AutoIncrementPK(name string) string
	// Placeholder is the bind parameter for argument n (1-based): "?" or "$1".
	Placeholder(n int) string
}

// Column is one column of a table.
type Column struct {
	Name    string
	Type    Type
	NotNull bool
	Default any // nil for none
	// References is "table (column)"; deletes cascade.
	References string
	PrimaryKey bool // single-column primary key
	AutoID     bool // auto-numbered integer primary key
}

// Table is a table to create.
type Table struct {
	Name       string
	Columns    []Column
	PrimaryKey []string   // composite primary key
	Unique     [][]string // unique constraints
}

// Op is one schema change.
type Op interface {
	sql(d Dialect) []string
}

type createTable struct{ t Table }
type createIndex struct {
	name, table string
	cols        []string
}
type addColumn struct {
	table string
	c     Column
}
type execSQL struct{ query string }

// CreateTable creates a table.
func CreateTable(t Table) Op { return createTable{t} }

// CreateIndex creates a (non-unique) index.
func CreateIndex(name, table string, cols ...string) Op { return createIndex{name, table, cols} }

// AddColumn adds a column to an existing table.
func AddColumn(table string, c Column) Op { return addColumn{table, c} }

// Exec runs a statement written in portable SQL (no placeholders, no system-specific
// functions), for data changes.
func Exec(query string) Op { return execSQL{query} }

func columnSQL(d Dialect, c Column) string {
	if c.AutoID {
		return d.AutoIncrementPK(c.Name)
	}
	var b strings.Builder
	b.WriteString(c.Name + " " + d.ColumnType(c.Type))
	if c.PrimaryKey {
		b.WriteString(" PRIMARY KEY")
	}
	if c.References != "" {
		b.WriteString(" REFERENCES " + c.References + " ON DELETE CASCADE")
	}
	if c.NotNull {
		b.WriteString(" NOT NULL")
	}
	if c.Default != nil {
		b.WriteString(" DEFAULT " + d.Literal(c.Type, c.Default))
	}
	return b.String()
}

func (o createTable) sql(d Dialect) []string {
	var parts []string
	for _, c := range o.t.Columns {
		parts = append(parts, columnSQL(d, c))
	}
	if len(o.t.PrimaryKey) > 0 {
		parts = append(parts, "PRIMARY KEY ("+strings.Join(o.t.PrimaryKey, ", ")+")")
	}
	for _, u := range o.t.Unique {
		parts = append(parts, "UNIQUE ("+strings.Join(u, ", ")+")")
	}
	return []string{"CREATE TABLE " + o.t.Name + " (\n    " + strings.Join(parts, ",\n    ") + "\n)"}
}

func (o createIndex) sql(Dialect) []string {
	return []string{"CREATE INDEX " + o.name + " ON " + o.table + " (" + strings.Join(o.cols, ", ") + ")"}
}

func (o addColumn) sql(d Dialect) []string {
	return []string{"ALTER TABLE " + o.table + " ADD COLUMN " + columnSQL(d, o.c)}
}

func (o execSQL) sql(Dialect) []string { return []string{o.query} }

// Migration is one versioned step.
type Migration struct {
	Version string
	Ops     []Op
}

// SQL returns the statements a migration runs on d (for review, and for tests).
func (m Migration) SQL(d Dialect) []string {
	var out []string
	for _, op := range m.Ops {
		out = append(out, op.sql(d)...)
	}
	return out
}

// Up applies every migration in All that the database hasn't recorded yet, each in its own
// transaction.
func Up(ctx context.Context, db *sql.DB, d Dialect) error {
	return UpTo(ctx, db, d, "")
}

// UpTo is Up, stopping after version (all of them when version is "").
func UpTo(ctx context.Context, db *sql.DB, d Dialect, version string) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version `+d.ColumnType(Text)+` PRIMARY KEY, applied_at `+d.ColumnType(Int)+` NOT NULL)`); err != nil {
		return err
	}
	for _, m := range All {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations WHERE version = `+d.Placeholder(1), m.Version).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if err := apply(ctx, db, d, m); err != nil {
				return err
			}
		}
		if m.Version == version {
			break
		}
	}
	return nil
}

func apply(ctx context.Context, db *sql.DB, d Dialect, m Migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range m.SQL(d) {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("migration %s (%s): %w\n%s", m.Version, d.Name(), err, q)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (`+d.Placeholder(1)+`, `+d.Placeholder(2)+`)`, m.Version, time.Now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- dialects ------------------------------------------------------------------------------

// SQLite is the default database (modernc.org/sqlite, no cgo).
var SQLite Dialect = sqliteDialect{}

// Postgres is PostgreSQL 13 or later.
var Postgres Dialect = postgresDialect{}

type sqliteDialect struct{}

func (sqliteDialect) Name() string { return "sqlite" }
func (sqliteDialect) ColumnType(t Type) string {
	switch t {
	case Int, Bool:
		return "INTEGER"
	case Bytes:
		return "BLOB"
	}
	return "TEXT"
}
func (sqliteDialect) Literal(t Type, v any) string {
	if b, ok := v.(bool); ok {
		if b {
			return "1"
		}
		return "0"
	}
	return literal(v)
}
func (sqliteDialect) AutoIncrementPK(name string) string {
	return name + " INTEGER PRIMARY KEY AUTOINCREMENT"
}
func (sqliteDialect) Placeholder(int) string { return "?" }

type postgresDialect struct{}

func (postgresDialect) Name() string { return "postgres" }
func (postgresDialect) ColumnType(t Type) string {
	switch t {
	case Int:
		return "BIGINT"
	case Bool:
		return "BOOLEAN"
	case Bytes:
		return "BYTEA"
	}
	return "TEXT"
}
func (postgresDialect) Literal(t Type, v any) string {
	if b, ok := v.(bool); ok {
		return strconv.FormatBool(b)
	}
	return literal(v)
}
func (postgresDialect) AutoIncrementPK(name string) string {
	return name + " BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY"
}
func (postgresDialect) Placeholder(n int) string { return "$" + strconv.Itoa(n) }

func literal(v any) string {
	switch x := v.(type) {
	case string:
		return "'" + strings.ReplaceAll(x, "'", "''") + "'"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	}
	panic(fmt.Sprintf("migrate: unsupported default %T", v))
}
