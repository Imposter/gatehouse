package store

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gorm.io/gorm"
)

// Migration 009 gives the database realms: a realm column (every existing row is in realm
// "default") on the tables whose rows are looked up by anything but a user ID, and the
// provider sign-in (upstream, upstream_sub) unique per realm instead of across the whole
// database, so the same provider account can have an account in several realms.
//
// The tables and constraints are named here, not taken from the models, so the migration
// keeps doing the same thing as the models change.

// realmTables009 are the tables migration 009 gives a realm column.
var realmTables009 = []string{"users", "sessions", "interactions", "auth_codes", "grants",
	"dcr_clients", "audit", "identities", "email_tokens", "challenges"}

func addRealms(tx *gorm.DB) error {
	for _, t := range realmTables009 {
		if tx.Migrator().HasColumn(t, "realm") {
			continue
		}
		if err := tx.Exec(`ALTER TABLE ` + t + ` ADD COLUMN realm TEXT NOT NULL DEFAULT 'default'`).Error; err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
	}
	if tx.Dialector.Name() == Postgres {
		for _, t := range []string{"users", "identities"} {
			if err := realmUniquePostgres(tx, t); err != nil {
				return fmt.Errorf("%s: %w", t, err)
			}
		}
		return nil
	}
	// A legacy SQLite database declares UNIQUE (upstream, upstream_sub) in the table, which
	// SQLite can't drop: those tables are rebuilt without it, with foreign keys off (see
	// addUserReferences for why, and for the pinned connection).
	var inline []string
	for _, t := range []string{"users", "identities"} {
		var n int64
		if err := tx.Raw(`SELECT count(*) FROM pragma_index_list(?) WHERE origin = 'u'`, t).Scan(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			inline = append(inline, t)
		}
	}
	finish := func(tx *gorm.DB) error {
		for _, t := range inline {
			if err := rebuildWithoutUnique(tx, t); err != nil {
				return fmt.Errorf("%s: %w", t, err)
			}
		}
		for _, t := range []string{"users", "identities"} {
			stmts := []string{
				`DROP INDEX IF EXISTS ` + t + `_upstream_upstream_sub`,
				`CREATE UNIQUE INDEX IF NOT EXISTS ` + t + `_realm_upstream_sub ON ` + t + ` (realm, upstream, upstream_sub)`,
			}
			for _, q := range stmts {
				if err := tx.Exec(q).Error; err != nil {
					return fmt.Errorf("%s: %w", t, err)
				}
			}
		}
		return nil
	}
	if len(inline) == 0 {
		return finish(tx)
	}
	return tx.Connection(func(conn *gorm.DB) (err error) {
		conn = conn.Session(&gorm.Session{})
		if err := conn.Exec(`PRAGMA foreign_keys = OFF`).Error; err != nil {
			return err
		}
		defer func() {
			if on := conn.Exec(`PRAGMA foreign_keys = ON`).Error; on != nil && err == nil {
				err = fmt.Errorf("turning foreign keys back on: %w", on)
			}
		}()
		return conn.Transaction(func(tx *gorm.DB) error {
			var on int
			if err := tx.Raw(`PRAGMA foreign_keys`).Scan(&on).Error; err != nil {
				return err
			}
			if on != 0 {
				return errors.New("foreign keys are still on: not rebuilding tables")
			}
			if err := finish(tx); err != nil {
				return err
			}
			var broken []map[string]any
			if err := tx.Raw(`PRAGMA foreign_key_check`).Scan(&broken).Error; err != nil {
				return err
			}
			if len(broken) > 0 {
				return fmt.Errorf("%d rows reference missing rows after rebuilding the tables", len(broken))
			}
			return nil
		})
	})
}

// realmUniquePostgres replaces table t's unique (upstream, upstream_sub), a table
// constraint (legacy databases) or an index (GORM's), with a unique index per realm.
func realmUniquePostgres(tx *gorm.DB, t string) error {
	var names []string
	if err := tx.Raw(`SELECT conname FROM pg_constraint WHERE conrelid = to_regclass(?) AND contype = 'u'
		AND pg_get_constraintdef(oid) = 'UNIQUE (upstream, upstream_sub)'`, t).Scan(&names).Error; err != nil {
		return err
	}
	for _, n := range names {
		if err := tx.Exec(`ALTER TABLE ` + t + ` DROP CONSTRAINT "` + strings.ReplaceAll(n, `"`, `""`) + `"`).Error; err != nil {
			return err
		}
	}
	for _, q := range []string{
		`DROP INDEX IF EXISTS ` + t + `_upstream_upstream_sub`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ` + t + `_realm_upstream_sub ON ` + t + ` (realm, upstream, upstream_sub)`,
	} {
		if err := tx.Exec(q).Error; err != nil {
			return err
		}
	}
	return nil
}

var (
	inlineUnique009 = regexp.MustCompile(`,\s*UNIQUE\s*\(\s*upstream\s*,\s*upstream_sub\s*\)`)
	createTable009  = regexp.MustCompile("^CREATE TABLE\\s+[`\"]?([A-Za-z_]+)[`\"]?\\s*\\(")
)

// rebuildWithoutUnique recreates SQLite table t without its inline
// UNIQUE (upstream, upstream_sub), keeping its rows and indexes.
func rebuildWithoutUnique(tx *gorm.DB, t string) error {
	var ddl string
	if err := tx.Raw(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&ddl).Error; err != nil {
		return err
	}
	var indexes []string
	if err := tx.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL`, t).Scan(&indexes).Error; err != nil {
		return err
	}
	m := createTable009.FindStringSubmatchIndex(ddl)
	if m == nil || ddl[m[2]:m[3]] != t || len(inlineUnique009.FindAllStringIndex(ddl, -1)) != 1 {
		return errors.New("the table's definition isn't the one Gatehouse created, so it can't make its UNIQUE (upstream, upstream_sub) per realm itself: " +
			"recreate the table without that constraint, then start again")
	}
	tmp := t + "__009"
	create := "CREATE TABLE `" + tmp + "` (" + inlineUnique009.ReplaceAllString(ddl[m[1]:], "")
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
