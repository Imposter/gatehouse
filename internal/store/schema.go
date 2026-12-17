package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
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
			// Processes opening one SQLite file together (the server and a CLI command, say)
			// set it up one at a time, through a lock file beside it: switching a new file to
			// WAL fails at once rather than waiting, and so would a race to create the schema.
			if migrate {
				unlock, err := lockFile(database + ".lock")
				if err != nil {
					return nil, err
				}
				defer unlock()
			}
		}
		dsn := "file:" + database + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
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
var migrations = []*gormigrate.Migration{
	{
		// The first GORM version (04582cb) created tables without their reference to users,
		// so deleting a user left their rows behind. Delete those rows, then add the
		// references. Databases that already have them (fresh ones, and those the earlier
		// hand-written migrations built) are left as they are.
		ID:      "007_user_references",
		Migrate: addUserReferences,
	},
}

// addUserReferences is migration 007. The tables are listed here, not taken from the
// models, so the migration keeps doing the same thing as the models change.
func addUserReferences(tx *gorm.DB) error {
	tables := []string{"sessions", "grants", "consents", "identities", "passwords", "totp",
		"recovery_codes", "passkeys", "email_tokens", "login_throttle", "login_sources"}
	var missing []string
	for _, t := range tables {
		has, err := referencesUsers(tx, t)
		if err != nil {
			return err
		}
		if !has {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	orphans := func(tx *gorm.DB) error {
		for _, t := range append([]string{"auth_codes"}, tables...) {
			if err := tx.Exec(`DELETE FROM ` + t + ` WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = ` + t + `.user_id)`).Error; err != nil {
				return err
			}
		}
		return tx.Exec(`DELETE FROM refresh_tokens WHERE NOT EXISTS (SELECT 1 FROM grants g WHERE g.id = refresh_tokens.grant_id)`).Error
	}
	if tx.Dialector.Name() == Postgres {
		// Runs in gormigrate's transaction.
		if err := orphans(tx); err != nil {
			return err
		}
		for _, t := range missing {
			if err := tx.Exec(`ALTER TABLE ` + t + ` ADD CONSTRAINT fk_` + t + `_owner FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE`).Error; err != nil {
				return err
			}
		}
		return nil
	}
	// SQLite can't add a constraint to a table: rebuild each table with it, the way SQLite
	// documents (https://sqlite.org/lang_altertable.html#otheralter). Foreign keys are off
	// during the rebuild, so dropping the old table cascades nowhere, and checked at the end.
	if err := tx.Exec(`PRAGMA foreign_keys = OFF`).Error; err != nil {
		return err
	}
	defer tx.Exec(`PRAGMA foreign_keys = ON`)
	return tx.Transaction(func(tx *gorm.DB) error {
		if err := orphans(tx); err != nil {
			return err
		}
		for _, t := range missing {
			if err := rebuildWithUserReference(tx, t); err != nil {
				return fmt.Errorf("%s: %w", t, err)
			}
		}
		var broken []map[string]any
		if err := tx.Raw(`PRAGMA foreign_key_check`).Scan(&broken).Error; err != nil {
			return err
		}
		if len(broken) > 0 {
			return fmt.Errorf("%d rows reference missing rows after adding the references", len(broken))
		}
		return nil
	})
}

// referencesUsers reports whether table t has a foreign key to users.
func referencesUsers(tx *gorm.DB, t string) (bool, error) {
	var n int64
	var err error
	if tx.Dialector.Name() == Postgres {
		err = tx.Raw(`SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND conrelid = to_regclass(?) AND confrelid = to_regclass('users')`, t).Scan(&n).Error
	} else {
		err = tx.Raw(`SELECT count(*) FROM pragma_foreign_key_list(?) WHERE "table" = 'users'`, t).Scan(&n).Error
	}
	return n > 0, err
}

// rebuildWithUserReference recreates SQLite table t (as GORM created it) with a cascading
// reference to users, keeping its rows and indexes.
func rebuildWithUserReference(tx *gorm.DB, t string) error {
	var ddl string
	if err := tx.Raw(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&ddl).Error; err != nil {
		return err
	}
	var indexes []string
	if err := tx.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL`, t).Scan(&indexes).Error; err != nil {
		return err
	}
	prefix := "CREATE TABLE `" + t + "` ("
	end := strings.LastIndex(ddl, ")")
	if !strings.HasPrefix(ddl, prefix) || end < len(prefix) {
		return fmt.Errorf("unexpected table definition")
	}
	tmp := t + "__007"
	create := "CREATE TABLE `" + tmp + "` (" + ddl[len(prefix):end] +
		",CONSTRAINT `fk_" + t + "_owner` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE" + ddl[end:]
	stmts := []string{
		create,
		"INSERT INTO `" + tmp + "` SELECT * FROM `" + t + "`",
		"DROP TABLE `" + t + "`",
		"ALTER TABLE `" + tmp + "` RENAME TO `" + t + "`",
	}
	for _, q := range append(stmts, indexes...) {
		if err := tx.Exec(q).Error; err != nil {
			return err
		}
	}
	return nil
}

// legacyVersion is the last version of the schema the earlier hand-written migrations built,
// which the models in models.go reproduce. Such a database is adopted as it is.
const legacyVersion = "006_wider_sources"

// migrate brings the schema up to date. On PostgreSQL it holds a lock while it does, so
// instances started together don't create the same tables at once: the others wait, then
// find nothing left to do. On SQLite a lock file does the same.
func (s *Store) migrate() error {
	if s.kind != Postgres {
		return migrateOn(s.db, s.kind) // under open's lock file
	}
	return s.db.Connection(func(conn *gorm.DB) error {
		// A new session on the pinned connection: the handle Connection passes keeps the
		// state of each call for the next, unlike s.db.
		conn = conn.Session(&gorm.Session{})
		const key = "gatehouse/migrate"
		if err := conn.Exec(`SELECT pg_advisory_lock(hashtext(?))`, key).Error; err != nil {
			return err
		}
		defer conn.Exec(`SELECT pg_advisory_unlock(hashtext(?))`, key)
		return migrateOn(conn, s.kind)
	})
}

func migrateOn(db *gorm.DB, kind string) error {
	if err := adoptLegacy(db); err != nil {
		return err
	}
	m := gormigrate.New(db, &gormigrate.Options{
		TableName:      versionTable,
		IDColumnName:   "id",
		IDColumnSize:   255,
		UseTransaction: kind == Postgres, // SQLite: DDL with one connection, in order
	}, migrations)
	m.InitSchema(func(tx *gorm.DB) error {
		return tx.AutoMigrate(models...)
	})
	return m.Migrate()
}

// adoptLegacy marks a database built by the earlier migrations (recorded in
// schema_migrations) as having the initial schema, so InitSchema doesn't run on it. A
// schema_migrations table with no Gatehouse tables beside it belongs to another program
// sharing the database, and is left alone.
func adoptLegacy(db *gorm.DB) error {
	mg := db.Migrator()
	if !mg.HasTable("schema_migrations") || !mg.HasTable("users") || mg.HasTable(versionTable) {
		return nil
	}
	var n int64
	if err := db.Table("schema_migrations").Where("version = ?", legacyVersion).Count(&n).Error; err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("this database was created by an older Gatehouse and is not at schema %s: upgrade it with that release first", legacyVersion)
	}
	return db.Transaction(func(tx *gorm.DB) error {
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
		// Back off for a random time that grows with each attempt, so transactions that
		// conflicted don't meet again at the same moment.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(rand.Int64N(int64(attempt+1) * int64(10*time.Millisecond)))):
		}
	}
	return err
}

// txAccount is tx for guess counting and known networks, which read and then write one
// account's rows. On PostgreSQL it takes a lock on the account first, so transactions for
// the same account wait for each other instead of failing as serialization conflicts: a
// burst of guesses from many networks queues, and the owner's own sign-in still goes
// through. With that lock the transaction needs no more than READ COMMITTED (SERIALIZABLE
// would take its snapshot before the wait). Every read-then-write of login_throttle and
// login_sources runs in one of these; the other changes there are plain deletes.
func (s *Store) txAccount(ctx context.Context, userID string, fn func(tx *gorm.DB) error) error {
	if s.kind != Postgres {
		return s.tx(ctx, fn)
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext(?))`, "gatehouse/account/"+userID).Error; err != nil {
			return err
		}
		return fn(tx)
	}, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

// txInsert is tx for a transaction that creates a row another request may create at the
// same moment, such as the user and identity of a first sign-in with a provider account.
// When the other request wins (a unique violation), it runs once more and finds that row.
func (s *Store) txInsert(ctx context.Context, fn func(tx *gorm.DB) error) error {
	err := s.tx(ctx, fn)
	if isUnique(err) {
		err = s.tx(ctx, fn)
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
