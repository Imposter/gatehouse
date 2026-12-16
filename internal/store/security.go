package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ---- login throttling ---------------------------------------------------------------------

// Attempt is the result of reserving a password or second-factor guess.
type Attempt struct {
	Allowed bool
	// AccountLocked is set when this request found the account-wide limit reached and
	// started the lock (so the owner can be told once).
	AccountLocked bool
}

// Throttle kinds: password guesses and second-factor codes are counted apart, so the
// small code budget can't be spent from many networks.
const (
	ThrottlePassword = ""
	ThrottleCode     = "code:"
)

// knownSourceTTL is how long a network stays known after a sign-in from it, and
// maxKnownSources how many an account keeps (the most recent).
const (
	knownSourceTTL  = 90 * 86400
	maxKnownSources = 5
)

// ReserveAttempt counts a guess against userID before it is checked: once per source
// network (perSource) and once for the whole account (perAccount, a ceiling for guesses
// spread over many networks). A count includes guesses still being checked, and a right
// guess is given back when its sign-in completes (SignedInFrom). A request that finds a
// count at its limit starts the lock and is refused, so the guesses that reached the limit
// were all checked, and a right one among them never locks anything.
//
// For passwords, the account-wide lock doesn't apply to a network the user has signed in
// from recently, so strangers elsewhere can't lock the owner out; second-factor codes get
// no such exception (whoever is guessing has the password, and may have signed in from
// those networks). Counting first and in one transaction means concurrent guesses can't all
// slip in before the first failure is recorded. Counts older than one lock period are
// forgotten; RecordFailure keeps the day's count for alerts.
func (s *Store) ReserveAttempt(ctx context.Context, userID, kind, source string, perSource, perAccount int, lock time.Duration) (Attempt, error) {
	var a Attempt
	err := s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		known := 0
		if kind == ThrottlePassword {
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM login_sources WHERE user_id = ? AND source = ? AND last_ok_at > ?`,
				userID, source, t-knownSourceTTL).Scan(&known); err != nil {
				return err
			}
		}
		type row struct {
			source  string
			max     int
			count   int
			until   int64
			updated int64
			skip    bool // the account-wide lock, which a known network passes
		}
		lockS := int64(lock.Seconds())
		rows := []*row{{source: kind + source, max: perSource}, {source: kind + "*", max: perAccount}}
		save := func(r *row) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO login_throttle (user_id, source, failed_count, locked_until, updated_at) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (user_id, source) DO UPDATE SET failed_count = excluded.failed_count, locked_until = excluded.locked_until, updated_at = excluded.updated_at`,
				userID, r.source, r.count, r.until, t)
			return err
		}
		for _, r := range rows {
			err := tx.QueryRowContext(ctx, `SELECT failed_count, locked_until, updated_at FROM login_throttle WHERE user_id = ? AND source = ?`, userID, r.source).Scan(&r.count, &r.until, &r.updated)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			known := known > 0 && r.source == kind+"*"
			switch {
			case r.until > t && known:
				r.skip = true
			case r.until > t:
				return nil // locked: not allowed
			case r.until != 0 || r.updated < t-lockS:
				r.count, r.until = 0, 0 // an expired lock, or old guesses: start a fresh count
			}
			if !r.skip && r.count >= r.max {
				if known {
					r.skip = true // the account is paused for everyone else; this network goes on
				}
				r.until, r.count = t+lockS, 0
				if r.source == kind+"*" {
					a.AccountLocked = true
				}
				if err := save(r); err != nil {
					return err
				}
				if !known {
					return nil // this request found the limit reached: refused
				}
			}
		}
		for _, r := range rows {
			if r.skip {
				continue
			}
			r.count++
			if err := save(r); err != nil {
				return err
			}
		}
		a.Allowed = true
		return nil
	})
	return a, err
}

// RecordFailure counts a wrong guess in the account's day window (a fixed 24 hours from the
// first failure) and reports whether this one reached alertAt for the first time in the
// window: guessing slow enough never to lock still gets the owner told, once a day.
func (s *Store) RecordFailure(ctx context.Context, userID, kind string, alertAt int) (alert bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		src := kind + "day"
		var count int
		var windowEnd int64
		var alerted bool
		err := tx.QueryRowContext(ctx, `SELECT failed_count, locked_until, alerted FROM login_throttle WHERE user_id = ? AND source = ?`, userID, src).Scan(&count, &windowEnd, &alerted)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if windowEnd <= t { // (locked_until holds the window's end for a day row)
			count, windowEnd, alerted = 0, t+86400, false
		}
		count++
		if count >= alertAt && !alerted {
			alert, alerted = true, true
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO login_throttle (user_id, source, failed_count, locked_until, updated_at, alerted) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (user_id, source) DO UPDATE SET failed_count = excluded.failed_count, locked_until = excluded.locked_until, updated_at = excluded.updated_at, alerted = excluded.alerted`,
			userID, src, count, windowEnd, t, alerted)
		return err
	})
	return alert, err
}

// AttemptSucceeded clears all of a user's guess counters, after something only the owner
// can do (a reset from their inbox, a password change, an email confirmation).
func (s *Store) AttemptSucceeded(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ?`, userID)
	return err
}

// SignedInFrom records a completed sign-in from source: its own guess counters are cleared
// and the network becomes known (the account keeps its maxKnownSources most recent). The
// guesses this sign-in itself reserved (a right password, a right code) are taken back from
// the account-wide counts; other counters stay, so an attacker's guesses aren't forgiven
// whenever the owner signs in.
func (s *Store) SignedInFrom(ctx context.Context, userID, source string, usedPassword, usedCode bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ? AND source IN (?, ?)`, userID, ThrottlePassword+source, ThrottleCode+source); err != nil {
			return err
		}
		for kind, used := range map[string]bool{ThrottlePassword: usedPassword, ThrottleCode: usedCode} {
			if !used {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE login_throttle SET failed_count = failed_count - 1
				WHERE user_id = ? AND source = ? AND failed_count > 0 AND locked_until <= ?`, userID, kind+"*", t); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO login_sources (user_id, source, last_ok_at) VALUES (?, ?, ?)
			ON CONFLICT (user_id, source) DO UPDATE SET last_ok_at = excluded.last_ok_at`, userID, source, t); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM login_sources WHERE user_id = ? AND source NOT IN (
			SELECT source FROM login_sources WHERE user_id = ? ORDER BY last_ok_at DESC, source LIMIT ?)`, userID, userID, maxKnownSources)
		return err
	})
}

// ---- after a password reset ---------------------------------------------------------------

// RevokeUserGrants ends every app's access to the account: grants are revoked (their
// refresh tokens stop working), authorization codes not yet redeemed are spent, and
// remembered consents are forgotten, so the next authorization asks again. Known networks
// are forgotten too (see ReserveAttempt), and sign-ins waiting for their second step end.
func (s *Store) RevokeUserGrants(ctx context.Context, userID, reason string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE grants SET revoked_at = ?, revoked_reason = ? WHERE user_id = ? AND revoked_at IS NULL`, []any{t, reason, userID}},
			{`UPDATE auth_codes SET used_at = ? WHERE user_id = ? AND used_at IS NULL`, []any{t, userID}},
			{`DELETE FROM consents WHERE user_id = ?`, []any{userID}},
			// Networks signed in from with the old password are no longer the owner's.
			{`DELETE FROM login_sources WHERE user_id = ?`, []any{userID}},
			// Sign-ins that got past the old password and wait for their second step end.
			{`UPDATE interactions SET pending_user_id = '', pending_amr = '' WHERE pending_user_id = ?`, []any{userID}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

// RemoveOtherSignIns deletes every way into the account except the password: passkeys,
// TOTP, recovery codes and linked providers. Used when a reset proves ownership of an
// address the account hadn't verified, so whatever someone else set up beforehand goes.
func (s *Store) RemoveOtherSignIns(ctx context.Context, userID string) error {
	if err := s.DeleteFactors(ctx, userID); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM identities WHERE user_id = ?`, userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE users SET upstream = 'local', upstream_sub = id WHERE id = ?`, userID)
		return err
	})
}

// IdentityKeys returns "<upstream>:<sub>" for each provider sign-in the user has now (what
// access and role `subjects` rules match, besides the Gatehouse user ID).
func (s *Store) IdentityKeys(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT upstream, upstream_sub FROM identities WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var up, sub string
		if err := rows.Scan(&up, &sub); err != nil {
			return nil, err
		}
		out = append(out, up+":"+sub)
	}
	return out, rows.Err()
}

// ---- dynamic client registration ----------------------------------------------------------

var ErrFull = errors.New("store: limit reached")

// DCR limits. A network (an IPv6 /64 or IPv4 address) may hold dcrUnusedPerSource clients
// that haven't completed an authorization yet, its wider allocation (an IPv6 /48)
// dcrUnusedPerWide, and unused clients together at most half the table, so they can never
// crowd out clients in use. A new client is safe from eviction for dcrGrace, time to
// finish its first sign-in.
const (
	dcrUnusedPerSource = 5
	dcrUnusedPerWide   = 10
	dcrGrace           = 30 * 60
)

// CreateDCRClientCapped registers a client from source (and its wider network wide),
// keeping at most limit. Where a limit is reached, an unused client makes room:
//   - at a network's own limit, that network's oldest unused client past its grace;
//   - at the unused or total limit, the oldest unused client past its grace (the
//     registrant's own first), or failing that, the oldest unused client of the wider
//     network holding the most, if it holds more than the registrant's: whoever floods
//     the table pays for it, and newcomers with equal shares don't evict each other.
//
// ErrFull when nothing can make room. Everything runs in one transaction.
func (s *Store) CreateDCRClientCapped(ctx context.Context, c *DCRClient, limit int, source, wide string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		count := func(q string, args ...any) (int, error) {
			var n int
			err := tx.QueryRowContext(ctx, q, args...).Scan(&n)
			return n, err
		}
		evict := func(q string, args ...any) (bool, error) {
			res, err := tx.ExecContext(ctx, `DELETE FROM dcr_clients WHERE client_id IN (`+q+` LIMIT 1)`, args...)
			if err != nil {
				return false, err
			}
			n, _ := res.RowsAffected()
			return n > 0, nil
		}
		const unusedOld = `SELECT client_id FROM dcr_clients WHERE used_at IS NULL AND created_at < ?`
		for _, lim := range []struct {
			col string
			key string
			max int
		}{{"source", source, dcrUnusedPerSource}, {"source_wide", wide, dcrUnusedPerWide}} {
			n, err := count(`SELECT count(*) FROM dcr_clients WHERE used_at IS NULL AND `+lim.col+` = ?`, lim.key)
			if err != nil {
				return err
			}
			if n >= lim.max {
				ok, err := evict(unusedOld+` AND `+lim.col+` = ? ORDER BY created_at, client_id`, t-dcrGrace, lim.key)
				if err != nil {
					return err
				}
				if !ok {
					return ErrFull
				}
			}
		}
		total, err := count(`SELECT count(*) FROM dcr_clients`)
		if err != nil {
			return err
		}
		unused, err := count(`SELECT count(*) FROM dcr_clients WHERE used_at IS NULL`)
		if err != nil {
			return err
		}
		if total >= limit || unused >= max(1, limit/2) {
			ok, err := evict(unusedOld+` ORDER BY CASE WHEN source = ? THEN 0 ELSE 1 END, created_at, client_id`, t-dcrGrace, source)
			if err != nil {
				return err
			}
			if !ok {
				// Everything unused is still in its grace. A network holding more than its
				// share pays: the oldest client of the wider network holding the most goes,
				// if that is more than the registrant's own network holds.
				var top string
				var topN int
				err := tx.QueryRowContext(ctx, `SELECT source_wide, count(*) FROM dcr_clients WHERE used_at IS NULL
					GROUP BY source_wide ORDER BY count(*) DESC, min(created_at) LIMIT 1`).Scan(&top, &topN)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				mine, err := count(`SELECT count(*) FROM dcr_clients WHERE used_at IS NULL AND source_wide = ?`, wide)
				if err != nil {
					return err
				}
				if topN > mine+1 {
					if ok, err = evict(`SELECT client_id FROM dcr_clients WHERE used_at IS NULL AND source_wide = ? ORDER BY created_at, client_id`, top); err != nil {
						return err
					}
				}
			}
			if !ok {
				return ErrFull
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO dcr_clients (client_id, secret_hash, metadata, created_at, source, source_wide) VALUES (?, ?, ?, ?, ?, ?)`,
			c.ClientID, c.SecretHash, string(c.Metadata), t, source, wide)
		return err
	})
}

// DCRClientUsed records that a registered client completed an authorization.
func (s *Store) DCRClientUsed(ctx context.Context, clientID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE dcr_clients SET used_at = ? WHERE client_id = ?`, now(), clientID)
	return err
}
