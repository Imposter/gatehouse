package store

// Checks from the eighth security review: the repair keeps every row and changes nothing when
// it fails, account deletion and resets during guesses, the migration and lock files, the
// inert Owner association, and traffic beside Prune. The concurrency checks mean most on
// PostgreSQL (GATEHOUSE_TEST_POSTGRES).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"
)

// r8Dump is every row of every table (but the migration record), as sorted text.

func r8Dump(t *testing.T, db *gorm.DB) map[string][]string {
	t.Helper()
	var tables []string
	q := `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
	if db.Dialector.Name() == Postgres {
		q = `SELECT tablename FROM pg_tables WHERE schemaname = current_schema()`
	}
	if err := db.Raw(q).Scan(&tables).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, tbl := range tables {
		if tbl == versionTable {
			continue
		}
		// Each table has its own columns: read rows as maps to list them.
		var rows []map[string]any
		if err := db.Table(tbl).Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		out[tbl] = []string{}
		for _, r := range rows {
			keys := make([]string, 0, len(r))
			for k := range r {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&b, "%s=%v|", k, r[k])
			}
			out[tbl] = append(out[tbl], b.String())
		}
		sort.Strings(out[tbl])
	}
	return out
}

// tablesAddedAfter009 are the tables migrations after 009 create.
var tablesAddedAfter009 = []string{"jtis", "mail_outbox", "device_codes", "rp_sessions", "backchannel_outbox", "ciba_requests",
	"user_groups", "group_members", "user_roles", "user_attributes", "organizations", "org_members", "org_invites", "login_codes", "webhook_deliveries", "config_entities", "config_versions",
	"directory_jobs", "directory_disabled", "scim_users", "scim_groups", "instances", "upstream_revocations", "app_instances"}

// r8OldStore opens a database with the 04582cb schema (no references to users) without

// migrating, and fills every table for two users through the store's own methods.

func r8OldStore(t *testing.T) (database string, users []*User) {
	t.Helper()
	database = fixtureDatabase(t, "gorm_04582cb")
	old, err := open(database, false)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	// The store's methods write realm columns (migration 009, which comes after the repair
	// these tests are about): add them as 009 does, so the seed can go through those methods.
	for _, tbl := range realmTables009 {
		if err := old.db.Exec(`ALTER TABLE ` + tbl + ` ADD COLUMN realm TEXT NOT NULL DEFAULT 'default'`).Error; err != nil {
			t.Fatal(err)
		}
	}
	// And migration 013's DPoP columns.
	for _, tbl := range []string{"auth_codes", "grants"} {
		if err := old.db.Exec(`ALTER TABLE ` + tbl + ` ADD COLUMN dpop_jkt TEXT NOT NULL DEFAULT ''`).Error; err != nil {
			t.Fatal(err)
		}
	}
	// And migration 017's user locale.
	if err := old.db.Exec(`ALTER TABLE users ADD COLUMN locale TEXT NOT NULL DEFAULT ''`).Error; err != nil {
		t.Fatal(err)
	}
	// And migrations 020, 021 and 025's columns.
	for _, q := range []string{`ALTER TABLE auth_codes ADD COLUMN org_id TEXT NOT NULL DEFAULT ''`, `ALTER TABLE grants ADD COLUMN org_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE identities ADD COLUMN claims TEXT NOT NULL DEFAULT ''`, `ALTER TABLE grants ADD COLUMN amr TEXT NOT NULL DEFAULT ''`,
		// And migration 034's.
		`ALTER TABLE auth_codes ADD COLUMN attested BOOLEAN NOT NULL DEFAULT false`, `ALTER TABLE grants ADD COLUMN attested BOOLEAN NOT NULL DEFAULT false`,
		// And the impersonator migration's column.
		`ALTER TABLE sessions ADD COLUMN impersonator_id TEXT NOT NULL DEFAULT ''`} {
		if err := old.db.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	// And migration 033's column.
	blob := "BLOB"
	if old.kind == Postgres {
		blob = "BYTEA"
	}
	if err := old.db.Exec(`ALTER TABLE identities ADD COLUMN token ` + blob).Error; err != nil {
		t.Fatal(err)
	}
	// And migrations 023 and 024's user columns.
	for _, col := range []string{`phone TEXT NOT NULL DEFAULT ''`, `phone_verified BOOLEAN NOT NULL DEFAULT false`,
		`required_actions TEXT NOT NULL DEFAULT ''`, `terms_version TEXT NOT NULL DEFAULT ''`, `terms_accepted_at INTEGER NOT NULL DEFAULT 0`} {
		if err := old.db.Exec(`ALTER TABLE users ADD COLUMN ` + col).Error; err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		u, _ := r7Seed(t, old)
		users = append(users, u)
		if _, err := old.ReserveAttempt(ctx, u.ID, ThrottlePassword, "net", 5, 50, time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := old.SignedInFrom(ctx, u.ID, "home", false, false); err != nil {
			t.Fatal(err)
		}
	}
	return database, users
}

// Migration 007 keeps every row of every table, value for value, and leaves foreign keys

// on, no temporary table behind, and refresh tokens still tied to their grants.

func TestRepairKeepsEveryRow(t *testing.T) {
	database, users := r8OldStore(t)
	bare := openBare(t, database)
	before := r8Dump(t, bare)
	var tokens int64
	bare.Table("refresh_tokens").Count(&tokens)
	if tokens == 0 {
		t.Fatal("the seed made no refresh tokens")
	}
	if s, _ := bare.DB(); s != nil {
		s.Close()
	}
	st, err := Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	after := r8Dump(t, st.db)
	for tbl, rows := range before {
		if strings.Join(rows, "\n") != strings.Join(after[tbl], "\n") {
			t.Errorf("%s changed in the repair:\n before %d rows %v\n after  %d rows %v", tbl, len(rows), rows, len(after[tbl]), after[tbl])
		}
	}
	// Later migrations add tables of their own.
	if len(after) != len(before)+len(tablesAddedAfter009) {
		t.Errorf("tables before %d, after %d", len(before), len(after))
	}
	if st.kind == SQLite {
		var fk int
		st.db.Raw(`PRAGMA foreign_keys`).Scan(&fk)
		if fk != 1 {
			t.Errorf("foreign_keys is %d after the migration", fk)
		}
		var left []string
		st.db.Raw(`SELECT name FROM sqlite_master WHERE name LIKE '%__007%' OR sql LIKE '%__007%'`).Scan(&left)
		if len(left) > 0 {
			t.Errorf("temporary names left: %v", left)
		}
	}
	// Deleting a grant still takes its refresh tokens; deleting a user takes everything.
	var g Grant
	st.db.Take(&g, "user_id = ?", users[0].ID)
	st.db.Exec(`DELETE FROM grants WHERE id = ?`, g.ID)
	var n int64
	st.db.Table("refresh_tokens").Where("grant_id = ?", g.ID).Count(&n)
	if n != 0 {
		t.Errorf("refresh tokens outlived their grant")
	}
	// (auth_codes has no reference to users in any schema: DeleteUser deletes those itself.)
	st.db.Exec(`DELETE FROM auth_codes WHERE user_id = ?`, users[1].ID)
	if err := st.db.Exec(`DELETE FROM users WHERE id = ?`, users[1].ID).Error; err != nil {
		t.Fatal(err)
	}
	if left := r7Left(t, st, users[1].ID); len(left) > 0 {
		t.Errorf("no cascade after the repair: %v", left)
	}
}

// A repair that fails partway leaves the database exactly as it was, and the next start

// tries again.

func TestRepairFailureChangesNothing(t *testing.T) {
	database, _ := r8OldStore(t)
	if IsPostgresURL(database) {
		t.Skip("SQLite: the rebuild")
	}
	bare, err := open(database, false)
	if err != nil {
		t.Fatal(err)
	}
	// login_sources is the last table rebuilt: give it a definition the rebuild refuses.
	for _, q := range []string{
		`ALTER TABLE login_sources RENAME TO ls_old`,
		`CREATE TABLE login_sources (user_id text, source text, last_ok_at integer NOT NULL, PRIMARY KEY (user_id, source))`,
		`INSERT INTO login_sources SELECT * FROM ls_old`,
		`DROP TABLE ls_old`,
	} {
		if err := bare.db.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	before := r8Dump(t, bare.db)
	var ddlBefore []string
	bare.db.Raw(`SELECT sql FROM sqlite_master ORDER BY name`).Scan(&ddlBefore)
	bare.Close()

	if _, err := Open(database); err == nil {
		t.Fatal("the repair was expected to fail")
	} else {
		t.Logf("open: %v", err)
	}
	bare, err = open(database, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bare.Close()
	after := r8Dump(t, bare.db)
	var ddlAfter []string
	bare.db.Raw(`SELECT sql FROM sqlite_master ORDER BY name`).Scan(&ddlAfter)
	if strings.Join(ddlBefore, "\n") != strings.Join(ddlAfter, "\n") {
		t.Errorf("the schema changed in a failed repair")
	}
	for tbl, rows := range before {
		if strings.Join(rows, "\n") != strings.Join(after[tbl], "\n") {
			t.Errorf("%s changed in a failed repair", tbl)
		}
	}
	var ids []string
	bare.db.Table(versionTable).Pluck("id", &ids)
	if len(ids) != 1 {
		t.Errorf("recorded after a failed repair: %v", ids)
	}
}

// PoC8 (K4): a 04582cb SQLite database whose table definitions aren't byte-for-byte what

// GORM wrote can't be opened by this version at all.

// Password reset (RevokeUserGrants) and a password change run while guesses arrive.

func TestResetDuringGuesses(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	u := r7User(t, s)
	s.SignedInFrom(ctx, u.ID, "home", false, false)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var errs sync.Map
	for w := 0; w < 48; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := s.ReserveAttempt(ctx, u.ID, ThrottlePassword, fmt.Sprintf("n-%d-%d", w, i), 5, 1_000_000, time.Minute); err != nil {
					errs.Store(r8Class(err), true)
				}
			}
		}(w)
	}
	time.Sleep(100 * time.Millisecond)
	for i := 0; i < 20; i++ {
		if err := s.RevokeUserGrants(ctx, u.ID, "password_reset"); err != nil {
			t.Errorf("RevokeUserGrants %d: %v", i, err)
		}
		if err := s.AttemptSucceeded(ctx, u.ID); err != nil {
			t.Errorf("AttemptSucceeded %d: %v", i, err)
		}
		if err := s.SignedInFrom(ctx, u.ID, "home", true, false); err != nil {
			t.Errorf("SignedInFrom %d: %v", i, err)
		}
		if err := s.Prune(ctx, PruneOptions{UnverifiedAfter: time.Hour}); err != nil {
			t.Errorf("Prune %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
	errs.Range(func(k, _ any) bool { t.Errorf("a guess failed with: %v", k); return true })
}

// Start-up waits without limit for an advisory lock that any session in the same database

// can hold (another Gatehouse in another schema, or any role that can connect).

// After Open returns, no advisory lock is held by the store's connections.

func TestMigrationLockReleased(t *testing.T) {
	s := testStore(t)
	if s.kind != Postgres {
		t.Skip("PostgreSQL: the advisory lock")
	}
	var n int
	s.db.Raw(`SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid WHERE l.locktype = 'advisory' AND a.pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database()) AND l.objid = (hashtext('gatehouse/migrate')::bigint & 4294967295)`).Scan(&n)
	if n != 0 {
		t.Errorf("%d sessions still hold the migration lock", n)
	}
	// And a failed migration releases it too: a second Open of a broken database returns.
	database := testDatabase(t)
	bare := openBare(t, database)
	bare.Exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at BIGINT NOT NULL)`)
	bare.Exec(`CREATE TABLE users (id TEXT PRIMARY KEY)`)
	for i := 0; i < 2; i++ {
		done := make(chan error, 1)
		go func() { _, err := Open(database); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("an older database opened")
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Open %d hangs: the lock of a failed migration was not released", i)
		}
	}
}

// The SQLite lock file: owner-only, left beside the database, and a symlink there is

// followed (so the directory must not be writable by others, as for the database itself).

func TestLockFile(t *testing.T) {
	if os.Getenv("GATEHOUSE_TEST_POSTGRES") != "" {
		t.Skip("SQLite: the lock file")
	}
	dir := t.TempDir()
	database := filepath.Join(dir, "gh.db")
	st, err := Open(database)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	fi, err := os.Stat(database + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("lock file mode %v", fi.Mode().Perm())
	}
	if fi.Size() != 0 {
		t.Errorf("lock file has content")
	}
	// A symlink in place of the lock file: its target is opened (created if missing), never
	// written or truncated.
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("keep"), 0o644)
	os.Remove(database + ".lock")
	os.Symlink(target, database+".lock")
	st, err = Open(database)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Errorf("the symlink's target was changed: %q", b)
	}
	// Opening while another process-like holder has the lock waits, then goes on.
	unlock, err := lockFile(database + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		st, err := Open(database)
		if err == nil {
			st.Close()
		}
		done <- err
	}()
	select {
	case <-done:
		t.Errorf("Open didn't wait for the lock")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// Exporting the embed must not make GORM read or write users through it.

func TestOwnerAssociationIsInert(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	u, _ := r7Seed(t, s)
	var before User
	s.db.Take(&before, "id = ?", u.ID)
	// Every query of an owned row leaves Owner nil.
	var sess []Session
	s.db.Find(&sess, "user_id = ?", u.ID)
	for _, x := range sess {
		if x.Owner != nil {
			t.Errorf("Owner loaded on a session")
		}
	}
	var gs []Grant
	s.db.Find(&gs, "user_id = ?", u.ID)
	if len(gs) == 0 {
		t.Fatal("no grants seeded")
	}
	for _, g := range gs {
		if g.Owner != nil {
			t.Errorf("Owner loaded on a grant")
		}
	}
	// Creating owned rows writes nothing to users.
	if _, _, err := s.CreateSession(ctx, u.ID, "local", "pwd", "ua", "192.0.2.9", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPassword(ctx, u.ID, "argon-2"); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkIdentity(ctx, u.ID, &Profile{Upstream: "github", Subject: "gh-" + NewID(), Email: "x@example.com"}); err != nil {
		t.Fatal(err)
	}
	var after User
	s.db.Take(&after, "id = ?", u.ID)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("users row changed:\n %+v\n %+v", before, after)
	}
	var users int64
	s.db.Model(&User{}).Count(&users)
	if users != 1 {
		t.Errorf("%d users", users)
	}
	// An owned row for a user that doesn't exist is refused by the reference.
	if _, _, err := s.CreateSession(ctx, "no-such-user", "local", "pwd", "ua", "192.0.2.9", time.Hour); err == nil {
		t.Errorf("a session for a missing user was created")
	}
	if _, err := s.ReserveAttempt(ctx, "no-such-user", ThrottlePassword, "n", 5, 50, time.Minute); err == nil {
		t.Errorf("a guess counter for a missing user was created")
	}
}

// txInsert: sign-ins, unlinks and deletes of one provider account at once never return

// anything but success, not-found or conflict.

func TestProviderSignInAgainstUnlinkAndDelete(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	p := &Profile{Upstream: "google", Subject: "g-" + NewID(), Email: "race@example.com", EmailVerified: true}
	host := r7User(t, s)
	var bad sync.Map
	var exhausted, total atomic.Int64
	var wg sync.WaitGroup
	deadline := time.Now().Add(2 * time.Second)
	for w := 0; w < 12; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for time.Now().Before(deadline) {
				var err error
				switch w % 4 {
				case 0, 1:
					var u *User
					if u, err = s.LoginIdentity(ctx, p); err == nil && w%4 == 1 && u.ID != host.ID {
						err = s.DeleteUser(ctx, u.ID)
					}
				case 2:
					err = s.LinkIdentity(ctx, host.ID, p)
				case 3:
					ids, _ := s.Identities(ctx, host.ID)
					for _, id := range ids {
						if _, e := s.UnlinkIdentity(ctx, host.ID, id.ID); e != nil {
							err = e
						}
					}
				}
				if err != nil && strings.Contains(err.Error(), "SQLSTATE 40001") {
					exhausted.Add(1) // ten serialization retries used up: this loop is far hotter than real traffic
				} else if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrConflict) {
					bad.Store(r8Class(err), true)
				}
				total.Add(1)
			}
		}(w)
	}
	wg.Wait()
	t.Logf("%s: %d operations, %d ran out of serialization retries", s.kind, total.Load(), exhausted.Load())
	bad.Range(func(k, _ any) bool { t.Errorf("unexpected error: %v", k); return true })
	var n int64
	s.db.Model(&Identity{}).Where("upstream = ? AND upstream_sub = ?", p.Upstream, p.Subject).Count(&n)
	if n > 1 {
		t.Errorf("%d identities for one provider account", n)
	}
	s.db.Raw(`SELECT count(*) FROM identities i WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = i.user_id)`).Scan(&n)
	if n != 0 {
		t.Errorf("%d identities without a user", n)
	}
}

// Prune's transaction reads every table to find orphans, and on PostgreSQL it is

// SERIALIZABLE: this measures what running it beside ordinary traffic costs. R8_NO_PRUNE=1

// runs the same traffic without Prune, for comparison.

func TestPruneBesideTraffic(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	for i := 0; i < 300; i++ {
		r7User(t, s)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var classes sync.Map
	var ops, failed atomic.Int64
	for w := 0; w < r8Workers(16); w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				op := "LoginIdentity"
				u, err := s.LoginIdentity(ctx, &Profile{Upstream: "google", Subject: fmt.Sprintf("s-%d-%d", w, i%20), Email: fmt.Sprintf("e-%d-%d@example.com", w, i%20), EmailVerified: true})
				if err == nil {
					op = "CreateSession"
					_, _, err = s.CreateSession(ctx, u.ID, "google", "fed", "ua", "192.0.2.1", time.Hour)
				}
				if err == nil {
					op = "CreateEmailToken"
					_, err = s.CreateEmailToken(ctx, u.ID, "verify", u.Email, time.Hour)
				}
				if err != nil {
					classes.Store(op+" "+r8Class(err), true)
					failed.Add(1)
				}
				ops.Add(1)
			}
		}(w)
	}
	pruneErrs := 0
	var worst time.Duration
	begin := time.Now()
	for time.Since(begin) < 3*time.Second {
		if os.Getenv("R8_NO_PRUNE") != "" {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		b := time.Now()
		if err := s.Prune(ctx, PruneOptions{UnverifiedAfter: time.Hour}); err != nil {
			pruneErrs++
		}
		if d := time.Since(b); d > worst {
			worst = d
		}
	}
	close(stop)
	wg.Wait()
	var cl []string
	classes.Range(func(k, _ any) bool { cl = append(cl, k.(string)); return true })
	t.Logf("%s (prune: %v): %d traffic operations in 3s, %d failed %v; %d prunes failed; slowest prune %s",
		s.kind, os.Getenv("R8_NO_PRUNE") == "", ops.Load(), failed.Load(), cl, pruneErrs, worst)
	if os.Getenv("R8_NO_PRUNE") == "" && (failed.Load() > 0 || pruneErrs > 0) {
		t.Errorf("beside Prune, %d traffic operations and %d prunes failed", failed.Load(), pruneErrs)
	}
}

// PoC8 (K5, a note): in a schema shared with another program that has a users table,

// start-up takes that table for its own. With the other program's schema_migrations it

// refuses as "an older Gatehouse"; without, AutoMigrate changes the other program's table.

// PoC8 (K5, a note): what the rebuild depends on. It turns foreign keys off with a PRAGMA

// on the pooled connection and never checks that the statements that follow run with them

// off. Run with them on (as on any new connection: the DSN turns them on), dropping the old

// grants table deletes every refresh token, and the final foreign_key_check sees nothing

// wrong.

func r8User(t *testing.T, s *Store) *User {
	t.Helper()
	u, err := s.CreateLocalUser(context.Background(), "u-"+NewID()+"@example.com", "U", false)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func r8Workers(def int) int {
	if n, err := strconv.Atoi(os.Getenv("R8_WORKERS")); err == nil && n > 0 {
		return n
	}
	return def
}

func r8Class(err error) string {
	s := err.Error()
	if i := strings.Index(s, "(SQLSTATE"); i >= 0 {
		return s[i:]
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// With the references in place, nothing of a user is left when the account is deleted

// while guesses at it are in flight (the guess counting is not under DeleteUser's lock).

func TestDeleteUserDuringGuesses(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	for round := 0; round < 5; round++ {
		u := r8User(t, s)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		var errs sync.Map
		for w := 0; w < r8Workers(32); w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					_, err := s.ReserveAttempt(ctx, u.ID, ThrottlePassword, fmt.Sprintf("n-%d-%d", w, i%7), 5, 1_000_000, time.Minute)
					if err != nil {
						errs.Store(r8Class(err), true)
					}
					if i%5 == 0 {
						s.RecordFailure(ctx, u.ID, ThrottlePassword, 100)
					}
					if d := os.Getenv("R8_PAUSE"); d != "" {
						p, _ := time.ParseDuration(d)
						time.Sleep(p)
					}
				}
			}(w)
		}
		time.Sleep(150 * time.Millisecond)
		begin := time.Now()
		err := s.DeleteUser(ctx, u.ID)
		took := time.Since(begin)
		time.Sleep(50 * time.Millisecond)
		close(stop)
		wg.Wait()
		var classes []string
		errs.Range(func(k, _ any) bool { classes = append(classes, k.(string)); return true })
		t.Logf("%s round %d: DeleteUser err=%v in %s; guess error classes: %v", s.kind, round, err, took, classes)
		if err != nil {
			t.Errorf("DeleteUser failed during a burst of guesses: %v", err)
			continue
		}
		var left int64
		s.db.Raw(`SELECT (SELECT count(*) FROM login_throttle WHERE user_id = ?) + (SELECT count(*) FROM login_sources WHERE user_id = ?)`, u.ID, u.ID).Scan(&left)
		if left > 0 {
			t.Errorf("%d guess-counter rows left after deleting during guesses", left)
		}
	}
}

// Measurement: what a burst of guesses at one account costs everyone else. N guesses in

// flight at one account; the latency of another user's ReserveAttempt and of a plain read.

// The SQLite rebuild refuses to run with foreign keys on, where dropping grants would delete
// every refresh token.
func TestRebuildRefusesWithForeignKeysOn(t *testing.T) {
	database, _ := r8OldStore(t)
	if IsPostgresURL(database) {
		t.Skip("SQLite: the rebuild")
	}
	bare := openBare(t, database)
	var before, after int64
	bare.Table("refresh_tokens").Count(&before)
	err := bare.Transaction(func(tx *gorm.DB) error {
		return rebuildTables(tx, func(*gorm.DB) error { return nil }, []string{"grants"})
	})
	bare.Table("refresh_tokens").Count(&after)
	if err == nil || before == 0 || after != before {
		t.Errorf("rebuild with foreign keys on: %v (refresh tokens %d before, %d after)", err, before, after)
	}
}

// A migration lock held by another deployment's schema doesn't hold this one up, and one
// held for this schema is waited for.
func TestMigrationLockPerSchema(t *testing.T) {
	database := testDatabase(t)
	if !IsPostgresURL(database) {
		t.Skip("PostgreSQL: the advisory lock")
	}
	hs, err := open(os.Getenv("GATEHOUSE_TEST_POSTGRES"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	holder, _ := hs.db.DB()
	conn, err := holder.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Another schema's key (the base URL's schema).
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(hashtext('gatehouse/migrate/' || current_schema()))`); err != nil {
		t.Fatal(err)
	}
	st, err := Open(database)
	if err != nil {
		t.Fatalf("held up by another schema's migration lock: %v", err)
	}
	// This schema's key.
	var schema string
	st.db.Raw(`SELECT current_schema()`).Scan(&schema)
	st.Close()
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock(hashtext('gatehouse/migrate/' || $1))`, schema); err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() {
		st, err := Open(database)
		if err == nil {
			st.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		t.Fatalf("opened while this schema's migration lock was held: %v", err)
	case <-time.After(time.Second):
	}
	conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock_all()`)
	if err := <-opened; err != nil {
		t.Errorf("after the lock was released: %v", err)
	}
}

// CreateEmailToken runs at READ COMMITTED under the account's lock: links asked for at the
// same moment for one account still leave only one that works, and links for different
// accounts don't fail each other.
func TestCreateEmailTokenConcurrent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	one := r8User(t, s)
	others := make([]*User, 16)
	for i := range others {
		others[i] = r8User(t, s)
	}
	var wg sync.WaitGroup
	var errs sync.Map
	toks := make([]string, 16)
	for i := range toks {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			tok, err := s.CreateEmailToken(ctx, one.ID, "verify", one.Email, time.Hour)
			if err != nil {
				errs.Store(r8Class(err), true)
			}
			toks[i] = tok
		}(i)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := s.CreateEmailToken(ctx, others[i].ID, "verify", others[i].Email, time.Hour); err != nil {
					errs.Store(r8Class(err), true)
				}
			}
		}(i)
	}
	wg.Wait()
	errs.Range(func(k, _ any) bool { t.Errorf("CreateEmailToken failed: %v", k); return true })
	var live int64
	s.db.Model(&emailToken{}).Where("user_id = ? AND kind = ? AND used_at IS NULL", one.ID, "verify").Count(&live)
	if live != 1 {
		t.Errorf("%d unused links for one account after concurrent requests, want 1", live)
	}
	usable := 0
	for _, tok := range toks {
		if _, err := s.UseEmailToken(ctx, tok, "verify"); err == nil {
			usable++
		}
	}
	if usable != 1 {
		t.Errorf("%d of the concurrent links worked, want 1", usable)
	}
}

// Sign-ins whose provider moves accounts to one address at once: only one account ends up
// verified at it (the move is the part of LoginIdentityCreated that stays SERIALIZABLE), and
// none of them fails. A later sign-in to an address another account has confirmed keeps
// the old address, unverified; repeat sign-ins to one account at once all succeed.
func TestLoginIdentityAddressChecks(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const n = 12
	target := normEmail("t-" + NewID() + "@example.com")
	profiles := make([]*Profile, n)
	for i := range profiles {
		profiles[i] = &Profile{Upstream: "google", Subject: "mv-" + NewID(), Email: fmt.Sprintf("old-%d-%s@example.com", i, NewID()), EmailVerified: true}
		if _, err := s.LoginIdentity(ctx, profiles[i]); err != nil {
			t.Fatal(err)
		}
	}
	_, _, other := r7Par(n, func(i int) error {
		p := *profiles[i]
		p.Email = target
		_, err := s.LoginIdentity(ctx, &p)
		return err
	})
	if len(other) > 0 {
		t.Errorf("%d of %d sign-ins moving to one address failed (first: %v)", len(other), n, other[0])
	}
	var verified int64
	s.db.Model(&User{}).Where("email = ? AND email_verified = ?", target, true).Count(&verified)
	if verified != 1 {
		t.Errorf("%d accounts verified at one address after concurrent sign-ins, want 1", verified)
	}

	// Sequentially: the address is now confirmed by one account, so another keeps its own.
	p := &Profile{Upstream: "google", Subject: "late-" + NewID(), Email: "late-" + NewID() + "@example.com", EmailVerified: true}
	if _, err := s.LoginIdentity(ctx, p); err != nil {
		t.Fatal(err)
	}
	moved := *p
	moved.Email = target
	u, err := s.LoginIdentity(ctx, &moved)
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != p.Email || u.EmailVerified {
		t.Errorf("sign-in to a confirmed address gave %q verified=%v, want %q unverified", u.Email, u.EmailVerified, p.Email)
	}

	// Repeat sign-ins to one account at once, with a new name: all succeed, one user.
	again := *p
	again.Name = "New name"
	_, _, other = r7Par(n, func(int) error { _, err := s.LoginIdentity(ctx, &again); return err })
	if len(other) > 0 {
		t.Errorf("%d of %d repeat sign-ins to one account failed (first: %v)", len(other), n, other[0])
	}
	if u, err := s.User(ctx, u.ID); err != nil || u.Name != "New name" {
		t.Errorf("after repeat sign-ins: %v, %+v", err, u)
	}
}
