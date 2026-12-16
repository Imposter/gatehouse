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
	// AccountLocked is set when this attempt reached the account-wide limit (so the owner
	// can be told once).
	AccountLocked bool
}

// Throttle kinds: password guesses and second-factor codes are counted apart, so the
// small code budget can't be spent from many networks.
const (
	ThrottlePassword = ""
	ThrottleCode     = "code:"
)

// ReserveAttempt counts a guess against userID before it is checked: once per source
// network (perSource) and once for the whole account (perAccount, a ceiling for guesses
// spread over many networks). It refuses when either is locked, except that the
// account-wide lock doesn't apply to a network the user has signed in from before, so
// strangers elsewhere can't lock the owner out. Counting first and in one transaction
// means concurrent guesses can't all slip in before the first failure is recorded. Counts
// older than one lock period are forgotten.
func (s *Store) ReserveAttempt(ctx context.Context, userID, kind, source string, perSource, perAccount int, lock time.Duration) (Attempt, error) {
	var a Attempt
	err := s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		var known int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM login_sources WHERE user_id = ? AND source = ? AND last_ok_at > ?`,
			userID, source, t-knownSourceTTL).Scan(&known); err != nil {
			return err
		}
		type row struct {
			source  string
			max     int
			count   int
			until   int64
			updated int64
		}
		rows := []*row{{source: kind + source, max: perSource}, {source: kind + "*", max: perAccount}}
		for _, r := range rows {
			err := tx.QueryRowContext(ctx, `SELECT failed_count, locked_until, updated_at FROM login_throttle WHERE user_id = ? AND source = ?`, userID, r.source).Scan(&r.count, &r.until, &r.updated)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if r.until > t && !(known > 0 && r.source == kind+"*") {
				return nil // locked: not allowed
			}
			if r.until != 0 && r.until <= t || r.until == 0 && r.updated < t-int64(lock.Seconds()) {
				r.count, r.until = 0, 0 // an expired lock, or old guesses: start a fresh count
			}
		}
		for _, r := range rows {
			if r.until > t {
				continue // the account-wide lock, which a known network passes; leave it running
			}
			r.count++
			if r.count >= r.max {
				r.until = t + int64(lock.Seconds())
				r.count = 0
				if r.source == kind+"*" {
					a.AccountLocked = true
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO login_throttle (user_id, source, failed_count, locked_until, updated_at) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (user_id, source) DO UPDATE SET failed_count = excluded.failed_count, locked_until = excluded.locked_until, updated_at = excluded.updated_at`,
				userID, r.source, r.count, r.until, t); err != nil {
				return err
			}
		}
		a.Allowed = true
		return nil
	})
	return a, err
}

// knownSourceTTL is how long a network stays known after a sign-in from it.
const knownSourceTTL = 90 * 86400

// AttemptSucceeded clears all of a user's guess counters, after something only the owner
// can do (a reset from their inbox, a password change, an email confirmation).
func (s *Store) AttemptSucceeded(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ?`, userID)
	return err
}

// SignedInFrom records a completed sign-in from source: its own guess counters are cleared
// and the network becomes known. Counters elsewhere stay, so an attacker's guesses aren't
// forgiven whenever the owner signs in.
func (s *Store) SignedInFrom(ctx context.Context, userID, source string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ? AND source IN (?, ?)`, userID, ThrottlePassword+source, ThrottleCode+source); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO login_sources (user_id, source, last_ok_at) VALUES (?, ?, ?)
			ON CONFLICT (user_id, source) DO UPDATE SET last_ok_at = excluded.last_ok_at`, userID, source, t)
		return err
	})
}

// ---- after a password reset ---------------------------------------------------------------

// RevokeUserGrants ends every app's access to the account: grants are revoked (their
// refresh tokens stop working), authorization codes not yet redeemed are spent, and
// remembered consents are forgotten, so the next authorization asks again.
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

// CreateDCRClientCapped registers a client, keeping at most max (checked and inserted in
// one transaction). When full, the oldest client that has never completed an authorization
// makes room, so registrations nobody uses can't hold the cap; ErrFull when every client
// has been used.
func (s *Store) CreateDCRClientCapped(ctx context.Context, c *DCRClient, max int) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM dcr_clients`).Scan(&n); err != nil {
			return err
		}
		if n >= max {
			res, err := tx.ExecContext(ctx, `DELETE FROM dcr_clients WHERE client_id IN (
				SELECT client_id FROM dcr_clients WHERE used_at IS NULL ORDER BY created_at, client_id LIMIT ?)`, n-max+1)
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); n-int(k) >= max {
				return ErrFull
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO dcr_clients (client_id, secret_hash, metadata, created_at) VALUES (?, ?, ?, ?)`, c.ClientID, c.SecretHash, string(c.Metadata), now())
		return err
	})
}

// DCRClientUsed records that a registered client completed an authorization.
func (s *Store) DCRClientUsed(ctx context.Context, clientID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE dcr_clients SET used_at = ? WHERE client_id = ?`, now(), clientID)
	return err
}
