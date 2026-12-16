package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ErrConflict means the change would clash with another account (an email or a linked
// sign-in that already belongs to someone else).
var ErrConflict = errors.New("conflict")

// ---- identities (upstream sign-ins) --------------------------------------------------------

type Identity struct {
	ID          string `json:"id"`
	UserID      string `json:"-"`
	Upstream    string `json:"upstream"`
	UpstreamSub string `json:"-"`
	Email       string `json:"email,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	LastLoginAt int64  `json:"last_login_at"`
}

// Profile is what an upstream provider says about the person signing in.
type Profile struct {
	Upstream, Subject, Email, Name, Picture string
	EmailVerified                           bool
}

// LoginIdentity records a sign-in through an upstream provider and returns the user it
// belongs to, creating the user on first sign-in. The user's profile follows the provider
// only for the identity the account was created with, and only until the user edits it.
// A provider identity is never matched to an existing account by email: linking is
// explicit (LinkIdentity), so an address someone controls at one provider can't take over
// an account created elsewhere.
func (s *Store) LoginIdentity(ctx context.Context, p *Profile) (*User, error) {
	var userID string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		t := now()
		err := tx.QueryRowContext(ctx, `SELECT user_id FROM identities WHERE upstream = ? AND upstream_sub = ?`, p.Upstream, p.Subject).Scan(&userID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			userID = NewID()
			if _, err := tx.ExecContext(ctx, `INSERT INTO users (`+userCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
				userID, p.Upstream, p.Subject, p.Email, p.EmailVerified, p.Name, p.Picture, t, t); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				NewID(), userID, p.Upstream, p.Subject, p.Email, t, t)
			return err
		case err != nil:
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE identities SET email = ?, last_login_at = ? WHERE upstream = ? AND upstream_sub = ?`, p.Email, t, p.Upstream, p.Subject); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, t, userID); err != nil {
			return err
		}
		// The email follows the provider unless another account has confirmed the address.
		// Then the account keeps its old address, but no longer as verified: the provider
		// has stopped vouching for it.
		email, verified := p.Email, p.EmailVerified
		var stored string
		if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, userID).Scan(&stored); err != nil {
			return err
		}
		if normEmail(email) == normEmail(stored) {
			// Unchanged at the provider: follow the provider, as at the first sign-in. That
			// another account has confirmed the same address since changes nothing here.
		} else if taken, err := emailVerifiedElsewhere(ctx, tx, normEmail(email), userID); err != nil {
			return err
		} else if taken {
			email, verified = stored, false
		}
		_, err = tx.ExecContext(ctx, `UPDATE users SET email = ?, email_verified = ?, name = ?, picture = ?
			WHERE id = ? AND upstream = ? AND upstream_sub = ? AND profile_locked = 0`,
			email, verified, p.Name, p.Picture, userID, p.Upstream, p.Subject)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.User(ctx, userID)
}

// LinkIdentity adds an upstream sign-in to an existing user. ErrConflict if that provider
// account already signs in to another user.
func (s *Store) LinkIdentity(ctx context.Context, userID string, p *Profile) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var owner string
		err := tx.QueryRowContext(ctx, `SELECT user_id FROM identities WHERE upstream = ? AND upstream_sub = ?`, p.Upstream, p.Subject).Scan(&owner)
		if err == nil {
			if owner == userID {
				return nil
			}
			return ErrConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		t := now()
		_, err = tx.ExecContext(ctx, `INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			NewID(), userID, p.Upstream, p.Subject, p.Email, t, t)
		return err
	})
}

func (s *Store) Identities(ctx context.Context, userID string) ([]*Identity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, upstream, upstream_sub, email, created_at, last_login_at FROM identities WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Identity{}
	for rows.Next() {
		var x Identity
		if err := rows.Scan(&x.ID, &x.UserID, &x.Upstream, &x.UpstreamSub, &x.Email, &x.CreatedAt, &x.LastLoginAt); err != nil {
			return nil, err
		}
		out = append(out, &x)
	}
	return out, rows.Err()
}

func (s *Store) UnlinkIdentity(ctx context.Context, userID, id string) (bool, error) {
	found := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var up, sub string
		err := tx.QueryRowContext(ctx, `SELECT upstream, upstream_sub FROM identities WHERE id = ? AND user_id = ?`, id, userID).Scan(&up, &sub)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		if _, err := tx.ExecContext(ctx, `DELETE FROM identities WHERE id = ?`, id); err != nil {
			return err
		}
		// If the account was created with this sign-in, free the provider account: signing
		// in with it again makes a new account instead of failing on the old record.
		_, err = tx.ExecContext(ctx, `UPDATE users SET upstream = 'unlinked', upstream_sub = id, profile_locked = 1
			WHERE id = ? AND upstream = ? AND upstream_sub = ?`, userID, up, sub)
		return err
	})
	return found, err
}

// SignInMethods counts how a user can still sign in: linked providers, a password, passkeys.
func (s *Store) SignInMethods(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM identities WHERE user_id = ?) +
		(SELECT count(*) FROM passwords WHERE user_id = ?) +
		(SELECT count(*) FROM passkeys WHERE user_id = ?)`, userID, userID, userID).Scan(&n)
	return n, err
}

// ---- local users and passwords ------------------------------------------------------------

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// emailTaken reports whether another account already owns this address: one that signs in
// with it (has a password) or has it verified.
func emailTaken(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, email, exceptUser string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM users u WHERE u.email = ? AND u.id <> ?
		AND (u.email_verified = 1 OR EXISTS (SELECT 1 FROM passwords p WHERE p.user_id = u.id))`, email, exceptUser).Scan(&n)
	return n > 0, err
}

// emailVerifiedElsewhere reports whether another account has confirmed this address. Only
// that blocks a provider's address from following the provider: an unconfirmed sign-up
// for the address proves nothing.
func emailVerifiedElsewhere(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, email, exceptUser string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE email = ? AND id <> ? AND email_verified = 1`, email, exceptUser).Scan(&n)
	return n > 0, err
}

// CreateLocalUser creates a password account (the password is set separately, by the
// sign-up itself or by an invite link). ErrConflict if the email is already in use.
func (s *Store) CreateLocalUser(ctx context.Context, email, name string, verified bool) (*User, error) {
	email = normEmail(email)
	id := NewID()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if taken, err := emailTaken(ctx, tx, email, ""); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		t := now()
		_, err := tx.ExecContext(ctx, `INSERT INTO users (`+userCols+`) VALUES (?, 'local', ?, ?, ?, ?, '', ?, 0, 0, 1)`,
			id, id, email, verified, name, t)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

// LocalLogin is what a password sign-in needs to know about an account.
type LocalLogin struct {
	User        *User
	Hash        string
	LockedUntil int64
}

// PasswordLogin finds the account that signs in with this email and a password.
func (s *Store) PasswordLogin(ctx context.Context, email string) (*LocalLogin, error) {
	var l LocalLogin
	var userID string
	err := s.db.QueryRowContext(ctx, `SELECT p.user_id, p.hash, p.locked_until FROM passwords p JOIN users u ON u.id = p.user_id
		WHERE u.email = ? ORDER BY u.email_verified DESC LIMIT 1`, normEmail(email)).Scan(&userID, &l.Hash, &l.LockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	l.User, err = s.User(ctx, userID)
	return &l, err
}

func (s *Store) PasswordHash(ctx context.Context, userID string) (string, error) {
	var h string
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM passwords WHERE user_id = ?`, userID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return h, err
}

// SetPassword sets or replaces a user's password hash and clears any lockout.
// ErrConflict if another account already signs in with the same email.
func (s *Store) SetPassword(ctx context.Context, userID, hash string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var email string
		if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, userID).Scan(&email); err != nil {
			return err
		}
		if email == "" {
			return ErrConflict // a password needs an email to sign in with
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM passwords p JOIN users u ON u.id = p.user_id WHERE u.email = ? AND u.id <> ?`, email, userID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrConflict
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO passwords (user_id, hash, changed_at) VALUES (?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET hash = excluded.hash, changed_at = excluded.changed_at, failed_count = 0, locked_until = 0`, userID, hash, now())
		return err
	})
}

func (s *Store) RemovePassword(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM passwords WHERE user_id = ?`, userID)
	return err
}

// LoginFailed counts a wrong password and locks the account for lock after max failures.
func (s *Store) LoginFailed(ctx context.Context, userID string, max int, lock time.Duration) error {
	_, err := s.db.ExecContext(ctx, `UPDATE passwords SET
		locked_until = CASE WHEN failed_count + 1 >= ? THEN ? ELSE locked_until END,
		failed_count = CASE WHEN failed_count + 1 >= ? THEN 0 ELSE failed_count + 1 END
		WHERE user_id = ?`, max, now()+int64(lock.Seconds()), max, userID)
	return err
}

func (s *Store) LoginSucceeded(ctx context.Context, userID string) error {
	t := now()
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, t, userID)
	return err
}

// ---- profile -------------------------------------------------------------------------------

func (s *Store) UpdateName(ctx context.Context, userID, name string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET name = ?, profile_locked = 1 WHERE id = ?`, name, userID)
	return err
}

// SetEmail changes a user's email. ErrConflict if another account owns it.
func (s *Store) SetEmail(ctx context.Context, userID, email string, verified bool) error {
	email = normEmail(email)
	return s.tx(ctx, func(tx *sql.Tx) error {
		if taken, err := emailTaken(ctx, tx, email, userID); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM passwords p JOIN users u ON u.id = p.user_id WHERE u.email = ? AND u.id <> ?`, email, userID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrConflict
		}
		_, err := tx.ExecContext(ctx, `UPDATE users SET email = ?, email_verified = ?, profile_locked = 1 WHERE id = ?`, email, verified, userID)
		return err
	})
}

func (s *Store) SetEmailVerified(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET email_verified = 1 WHERE id = ?`, userID)
	return err
}

// DeleteUser removes a user and everything that belongs to them (sessions, grants and
// refresh tokens, consents, sign-ins, factors).
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_codes WHERE user_id = ?`, userID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// RevokeOtherSessions ends every session of the user except keepHash (after a password
// change, say).
func (s *Store) RevokeOtherSessions(ctx context.Context, userID, keepHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id_hash <> ? AND revoked_at IS NULL`, now(), userID, keepHash)
	return err
}

// ---- TOTP and recovery codes ---------------------------------------------------------------

func (s *Store) TOTPSecret(ctx context.Context, userID string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, `SELECT secret FROM totp WHERE user_id = ?`, userID).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return b, err
}

func (s *Store) SetTOTP(ctx context.Context, userID string, encSecret []byte, step int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO totp (user_id, secret, created_at, last_step) VALUES (?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, created_at = excluded.created_at, last_step = excluded.last_step`, userID, encSecret, now(), step)
	return err
}

// UseTOTPStep records that the code for step was used; false if it (or a later one) already was.
func (s *Store) UseTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE totp SET last_step = ? WHERE user_id = ? AND last_step < ?`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) DeleteTOTP(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM totp WHERE user_id = ?`, userID)
	return err
}

// ReplaceRecoveryCodes stores new recovery code hashes, dropping the old ones.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
			return err
		}
		t := now()
		for _, h := range hashes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)`, userID, h, t); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) UseRecoveryCode(ctx context.Context, userID, hash string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`, now(), userID, hash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) RecoveryCodesLeft(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

func (s *Store) DeleteRecoveryCodes(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID)
	return err
}

// ---- passkeys ------------------------------------------------------------------------------

type Passkey struct {
	ID         string `json:"id"`
	UserID     string `json:"-"`
	Name       string `json:"name"`
	Credential []byte `json:"-"` // the go-webauthn Credential, as JSON
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

func (s *Store) AddPasskey(ctx context.Context, p *Passkey) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO passkeys (id, user_id, name, credential, created_at) VALUES (?, ?, ?, ?, ?)`, p.ID, p.UserID, p.Name, string(p.Credential), now())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrConflict
	}
	return err
}

func scanPasskeys(rows *sql.Rows) ([]*Passkey, error) {
	defer rows.Close()
	out := []*Passkey{}
	for rows.Next() {
		var p Passkey
		var cred string
		if err := rows.Scan(&p.ID, &p.UserID, &p.Name, &cred, &p.CreatedAt, &p.LastUsedAt); err != nil {
			return nil, err
		}
		p.Credential = []byte(cred)
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (s *Store) Passkeys(ctx context.Context, userID string) ([]*Passkey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, name, credential, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	return scanPasskeys(rows)
}

func (s *Store) UpdatePasskeyCredential(ctx context.Context, id string, cred []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE passkeys SET credential = ?, last_used_at = ? WHERE id = ?`, string(cred), now(), id)
	return err
}

func (s *Store) DeletePasskey(ctx context.Context, userID, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteFactors removes a user's TOTP, recovery codes and passkeys (an admin MFA reset).
func (s *Store) DeleteFactors(ctx context.Context, userID string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM totp WHERE user_id = ?`, `DELETE FROM recovery_codes WHERE user_id = ?`, `DELETE FROM passkeys WHERE user_id = ?`} {
			if _, err := tx.ExecContext(ctx, q, userID); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- email links ---------------------------------------------------------------------------

type EmailToken struct {
	UserID string
	Kind   string // verify, reset, invite, email_change
	Email  string
}

// CreateEmailToken returns a one-time token; earlier unused tokens of the same kind for the
// user stop working.
func (s *Store) CreateEmailToken(ctx context.Context, userID, kind, email string, ttl time.Duration) (string, error) {
	token := NewSecret()
	t := now()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND kind = ? AND used_at IS NULL`, t, userID, kind); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO email_tokens (token_hash, user_id, kind, email, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			Hash(token), userID, kind, email, t, t+int64(ttl.Seconds()))
		return err
	})
	return token, err
}

// UseEmailToken redeems a token of one of the given kinds, once.
func (s *Store) UseEmailToken(ctx context.Context, token string, kinds ...string) (*EmailToken, error) {
	return s.UseEmailTokenHash(ctx, Hash(token), kinds...)
}

// UseEmailTokenHash is UseEmailToken for a token known only by its stored hash (one held
// across a sign-in, see AuthParams.ConfirmEmail).
func (s *Store) UseEmailTokenHash(ctx context.Context, tokenHash string, kinds ...string) (*EmailToken, error) {
	var e EmailToken
	err := s.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT user_id, kind, email FROM email_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, tokenHash, now()).
			Scan(&e.UserID, &e.Kind, &e.Email)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		ok := false
		for _, k := range kinds {
			ok = ok || k == e.Kind
		}
		if !ok {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `UPDATE email_tokens SET used_at = ? WHERE token_hash = ?`, now(), tokenHash)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// PeekEmailToken returns a token's kind without using it (so the page can say what it's for).
func (s *Store) PeekEmailToken(ctx context.Context, token string) (*EmailToken, error) {
	return s.PeekEmailTokenHash(ctx, Hash(token))
}

// PeekEmailTokenHash is PeekEmailToken by the token's stored hash.
func (s *Store) PeekEmailTokenHash(ctx context.Context, tokenHash string) (*EmailToken, error) {
	var e EmailToken
	err := s.db.QueryRowContext(ctx, `SELECT user_id, kind, email FROM email_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, tokenHash, now()).
		Scan(&e.UserID, &e.Kind, &e.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &e, err
}

// ---- ceremony state ------------------------------------------------------------------------

func (s *Store) PutChallenge(ctx context.Context, key, userID, kind string, data []byte, ttl time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO challenges (key, user_id, kind, data, expires_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET user_id = excluded.user_id, kind = excluded.kind, data = excluded.data, expires_at = excluded.expires_at`,
		Hash(key), userID, kind, data, now()+int64(ttl.Seconds()))
	return err
}

// TakeChallenge returns and deletes a challenge, so each can be answered once.
func (s *Store) TakeChallenge(ctx context.Context, key, kind string) (userID string, data []byte, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT user_id, data FROM challenges WHERE key = ? AND kind = ? AND expires_at > ?`, Hash(key), kind, now()).Scan(&userID, &data)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM challenges WHERE key = ?`, Hash(key))
		return err
	})
	return
}

// PeekChallenge returns a challenge's user and data, without using it up.
func (s *Store) PeekChallenge(ctx context.Context, key, kind string) (userID string, data []byte, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT user_id, data FROM challenges WHERE key = ? AND kind = ? AND expires_at > ?`, Hash(key), kind, now()).Scan(&userID, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrNotFound
	}
	return userID, data, err
}

// SetInteractionPending records that the password was right and a second factor is due.
func (s *Store) SetInteractionPending(ctx context.Context, idHash, userID, amr string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE interactions SET pending_user_id = ?, pending_amr = ? WHERE id_hash = ?`, userID, amr, idHash)
	return err
}
