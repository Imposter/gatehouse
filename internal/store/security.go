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

// ReserveAttempt counts a guess against userID before it is checked: once per source
// network (perSource) and once for the whole account (perAccount, a higher ceiling for
// guesses spread over many networks). It refuses when either is locked. Counting first and
// in one transaction means concurrent guesses can't all slip in before the first failure
// is recorded. A successful sign-in clears the counters (AttemptSucceeded).
func (s *Store) ReserveAttempt(ctx context.Context, userID, source string, perSource, perAccount int, lock time.Duration) (Attempt, error) {
	var a Attempt
	err := s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		type row struct {
			source string
			max    int
			count  int
			until  int64
		}
		rows := []*row{{source: source, max: perSource}, {source: "*", max: perAccount}}
		for _, r := range rows {
			err := tx.QueryRowContext(ctx, `SELECT failed_count, locked_until FROM login_throttle WHERE user_id = ? AND source = ?`, userID, r.source).Scan(&r.count, &r.until)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if r.until > t {
				return nil // locked: not allowed
			}
			if r.until != 0 { // an expired lock starts a fresh count
				r.count, r.until = 0, 0
			}
		}
		for _, r := range rows {
			r.count++
			if r.count >= r.max {
				r.until = t + int64(lock.Seconds())
				r.count = 0
				if r.source == "*" {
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

// AttemptSucceeded clears a user's guess counters after a correct password or code.
func (s *Store) AttemptSucceeded(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ?`, userID)
	return err
}

// ---- after a password reset ---------------------------------------------------------------

// RevokeUserGrants revokes every grant of the user (their refresh tokens stop working).
func (s *Store) RevokeUserGrants(ctx context.Context, userID, reason string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE grants SET revoked_at = ?, revoked_reason = ? WHERE user_id = ? AND revoked_at IS NULL`, now(), reason, userID)
	return err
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

// CreateDCRClientCapped registers a client unless max are already registered (checked and
// inserted in one transaction).
func (s *Store) CreateDCRClientCapped(ctx context.Context, c *DCRClient, max int) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM dcr_clients`).Scan(&n); err != nil {
			return err
		}
		if n >= max {
			return ErrFull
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
