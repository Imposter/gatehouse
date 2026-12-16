package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-gormigrate/gormigrate/v2"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	sqlitedrv "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Supported database systems.
const (
	SQLite   = "sqlite"
	Postgres = "postgres"
)

// IsPostgresURL reports whether a database setting names a PostgreSQL server rather than a
// SQLite file.
func IsPostgresURL(database string) bool {
	return strings.HasPrefix(database, "postgres://") || strings.HasPrefix(database, "postgresql://")
}

// Open opens the database and brings its schema up to date. database is a SQLite file path
// (created if needed), ":memory:", or a PostgreSQL URL (postgres://user:pass@host/db).
func Open(database string) (*Store, error) { return open(database, true) }

// open is Open, optionally without migrating (for tests that build old databases).
func open(database string, migrate bool) (*Store, error) {
	var dialector gorm.Dialector
	kind := SQLite
	if IsPostgresURL(database) {
		kind = Postgres
		dialector = postgres.New(postgres.Config{DSN: database})
	} else {
		if database != ":memory:" {
			if err := os.MkdirAll(filepath.Dir(database), 0o700); err != nil {
				return nil, err
			}
		}
		dsn := "file:" + database + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
		// GORM's SQLite dialect, over the pure-Go modernc.org/sqlite driver (no cgo).
		dialector = sqlite.Dialector{DriverName: "sqlite", DSN: dsn}
	}
	db, err := gorm.Open(dialector, &gorm.Config{
		// Queries carry token hashes and personal data: never log them.
		Logger: logger.Discard,
		// Every multi-statement change runs in s.tx; single statements need no transaction.
		SkipDefaultTransaction: true,
		// Associations exist only to declare cascading foreign keys; never write through them.
		FullSaveAssociations: false,
	})
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	if kind == SQLite {
		// SQLite has one writer; a single connection serializes access without lock errors
		// and is plenty for an identity server.
		sqlDB.SetMaxOpenConns(1)
	} else {
		sqlDB.SetMaxOpenConns(20)
		sqlDB.SetMaxIdleConns(5)
		sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	}
	s := &Store{db: db, kind: kind}
	if !migrate {
		return s, nil
	}
	if err := s.migrate(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if kind == SQLite && database != ":memory:" {
		// The database holds hashes, sessions and personal data: owner only.
		for _, f := range []string{database, database + "-wal", database + "-shm"} {
			os.Chmod(f, 0o600)
		}
	}
	return s, nil
}

// Kind is the database system: SQLite or Postgres.
func (s *Store) Kind() string { return s.kind }

func (s *Store) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// DB is the underlying GORM handle, for tests and tools that need to reach past the store.
func (s *Store) DB() *gorm.DB { return s.db }

// ---- migrations --------------------------------------------------------------------------

// versionTable records the migrations applied (gormigrate's table).
const versionTable = "gatehouse_migrations"

// migrations is every schema change after the initial schema, in order. A fresh database is
// created from the models in one step and gets all of these marked as applied; an existing
// one runs those it hasn't recorded. Never edit one that has shipped: append a new one, and
// change the model in models.go to match. Each migration defines the shape it needs locally
// (a struct, or Migrator calls with column names) rather than using the current models, so it
// keeps doing the same thing as the models change.
var migrations = []*gormigrate.Migration{}

// legacyVersion is the last version of the schema the earlier hand-written migrations built,
// which the models in models.go reproduce. Such a database is adopted as it is.
const legacyVersion = "006_wider_sources"

func (s *Store) migrate() error {
	if err := s.adoptLegacy(); err != nil {
		return err
	}
	m := gormigrate.New(s.db, &gormigrate.Options{
		TableName:      versionTable,
		IDColumnName:   "id",
		IDColumnSize:   255,
		UseTransaction: s.kind == Postgres, // SQLite: DDL with one connection, in order
	}, migrations)
	m.InitSchema(func(tx *gorm.DB) error {
		return tx.AutoMigrate(models...)
	})
	return m.Migrate()
}

// adoptLegacy marks a database built by the earlier migrations (recorded in
// schema_migrations) as having the initial schema, so InitSchema doesn't run on it.
func (s *Store) adoptLegacy() error {
	mg := s.db.Migrator()
	if !mg.HasTable("schema_migrations") || mg.HasTable(versionTable) {
		return nil
	}
	var n int64
	if err := s.db.Table("schema_migrations").Where("version = ?", legacyVersion).Count(&n).Error; err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("this database was created by an older Gatehouse and is not at schema %s: upgrade it with that release first", legacyVersion)
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`CREATE TABLE ` + versionTable + ` (id VARCHAR(255) PRIMARY KEY)`).Error; err != nil {
			return err
		}
		// gormigrate's mark for "the initial schema exists", then every later migration is
		// still to run.
		return tx.Exec(`INSERT INTO `+versionTable+` (id) VALUES (?)`, "SCHEMA_INIT").Error
	})
}

// ---- transactions ----------------------------------------------------------------------

// tx runs fn in a transaction. On SQLite the single connection already serializes every
// transaction. On PostgreSQL the transaction is SERIALIZABLE, so read-then-write logic
// (guess counting, registration caps, one-time tokens) behaves as if transactions ran one at
// a time, and it is retried when PostgreSQL reports a serialization conflict. fn may run more
// than once, so it must set its results afresh each time.
func (s *Store) tx(ctx context.Context, fn func(tx *gorm.DB) error) error {
	if s.kind != Postgres {
		return s.db.WithContext(ctx).Transaction(fn)
	}
	opts := &sql.TxOptions{Isolation: sql.LevelSerializable}
	var err error
	for attempt := 0; attempt < 10; attempt++ {
		err = s.db.WithContext(ctx).Transaction(fn, opts)
		if !retryable(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 5 * time.Millisecond):
		}
	}
	return err
}

// retryable reports a PostgreSQL serialization failure or deadlock, which a retry resolves.
func retryable(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01")
}

// isUnique reports a unique or primary key violation.
func isUnique(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "23505"
	}
	var se *sqlitedrv.Error
	if errors.As(err, &se) {
		return se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || se.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY
	}
	return errors.Is(err, gorm.ErrDuplicatedKey)
}

// notFound turns GORM's and database/sql's "no row" into ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
