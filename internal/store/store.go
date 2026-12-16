// Package store keeps Gatehouse's state in SQLite. Every bearer secret (session ID,
// interaction ID, authorization code, refresh token) is stored only as its SHA-256 hash.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/migrate"
	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

// NewSecret returns 256 bits of randomness, base64url encoded.
func NewSecret() string { return randomString(32) }

// NewID returns a shorter random identifier (not a bearer secret).
func NewID() string { return randomString(16) }

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Hash is how secrets are stored and looked up.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func now() int64 { return time.Now().Unix() }

type Store struct {
	db *sql.DB
}

// Open opens (creating if needed) the SQLite database and applies migrations.
func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
	}
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite has one writer; a single connection serializes access without lock errors
	// and is plenty for an identity server.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if path != ":memory:" {
		// The database holds hashes, sessions and personal data: owner only.
		for _, f := range []string{path, path + "-wal", path + "-shm"} {
			os.Chmod(f, 0o600)
		}
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// migrate brings the schema up to date (the migrations are Go code in internal/migrate,
// written once for every supported database system).
func (s *Store) migrate() error {
	return migrate.Up(context.Background(), s.db, migrate.SQLite)
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// ---- users -----------------------------------------------------------------------------

type User struct {
	ID            string `json:"id"`
	Upstream      string `json:"upstream"`
	UpstreamSub   string `json:"upstream_sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	Picture       string `json:"picture,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	LastLoginAt   int64  `json:"last_login_at"`
	Disabled      bool   `json:"disabled"`
	ProfileLocked bool   `json:"-"` // the user edited their profile; upstream logins don't overwrite it
}

const userCols = `id, upstream, upstream_sub, email, email_verified, name, picture, created_at, last_login_at, disabled, profile_locked`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Upstream, &u.UpstreamSub, &u.Email, &u.EmailVerified, &u.Name, &u.Picture, &u.CreatedAt, &u.LastLoginAt, &u.Disabled, &u.ProfileLocked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (s *Store) User(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *Store) Users(ctx context.Context, query string) ([]*User, error) {
	q := `SELECT ` + userCols + ` FROM users`
	var args []any
	if query != "" {
		q += ` WHERE id = ? OR email = ? OR upstream_sub = ?`
		args = []any{query, strings.ToLower(query), query}
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY last_login_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserDisabled disables or enables a user. Disabling also ends their sessions and grants.
func (s *Store) SetUserDisabled(ctx context.Context, id string, disabled bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ? WHERE id = ?`, disabled, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if disabled {
			t := now()
			if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, t, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE grants SET revoked_at = ?, revoked_reason = 'user_disabled' WHERE user_id = ? AND revoked_at IS NULL`, t, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- sessions --------------------------------------------------------------------------

type Session struct {
	IDHash     string `json:"id"`
	UserID     string `json:"-"`
	CSRF       string `json:"-"`
	Upstream   string `json:"upstream"`
	AuthTime   int64  `json:"auth_time"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at"`
	ExpiresAt  int64  `json:"expires_at"`
	UserAgent  string `json:"user_agent"`
	IP         string `json:"ip"`
	AMR        string `json:"amr"` // space-separated RFC 8176 methods: pwd otp hwk fed ...
}

const sessionCols = `id_hash, user_id, csrf, upstream, auth_time, created_at, last_seen_at, expires_at, user_agent, ip, amr`

func scanSession(row interface{ Scan(...any) error }) (*Session, error) {
	var x Session
	err := row.Scan(&x.IDHash, &x.UserID, &x.CSRF, &x.Upstream, &x.AuthTime, &x.CreatedAt, &x.LastSeenAt, &x.ExpiresAt, &x.UserAgent, &x.IP, &x.AMR)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &x, err
}

// CreateSession starts a browser SSO session and returns its (unhashed) ID for the cookie.
func (s *Store) CreateSession(ctx context.Context, userID, upstream, amr, userAgent, ip string, maxTTL time.Duration) (string, *Session, error) {
	id := NewSecret()
	t := now()
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	x := &Session{IDHash: Hash(id), UserID: userID, CSRF: NewSecret(), Upstream: upstream, AuthTime: t, CreatedAt: t, LastSeenAt: t, ExpiresAt: t + int64(maxTTL.Seconds()), UserAgent: userAgent, IP: ip, AMR: amr}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (`+sessionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.IDHash, x.UserID, x.CSRF, x.Upstream, x.AuthTime, x.CreatedAt, x.LastSeenAt, x.ExpiresAt, x.UserAgent, x.IP, x.AMR)
	return id, x, err
}

// ActiveSession returns a live session by its cookie value, and refreshes its idle timer.
func (s *Store) ActiveSession(ctx context.Context, cookie string, idle time.Duration) (*Session, *User, error) {
	if cookie == "" {
		return nil, nil, ErrNotFound
	}
	t := now()
	x, err := scanSession(s.db.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM sessions
		WHERE id_hash = ? AND revoked_at IS NULL AND expires_at > ? AND last_seen_at > ?`,
		Hash(cookie), t, t-int64(idle.Seconds())))
	if err != nil {
		return nil, nil, err
	}
	u, err := s.User(ctx, x.UserID)
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled {
		return nil, nil, ErrNotFound
	}
	if t-x.LastSeenAt > 60 {
		s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?`, t, x.IDHash)
	}
	return x, u, nil
}

func (s *Store) UserSessions(ctx context.Context, userID string) ([]*Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_seen_at DESC`, userID, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		x, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// RevokeSession ends a session. With userID set, only that user's session is touched.
func (s *Store) RevokeSession(ctx context.Context, idHash, userID string) (bool, error) {
	q := `UPDATE sessions SET revoked_at = ? WHERE id_hash = ? AND revoked_at IS NULL`
	args := []any{now(), idHash}
	if userID != "" {
		q += ` AND user_id = ?`
		args = append(args, userID)
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ---- interactions ----------------------------------------------------------------------

// AuthParams is a validated authorization request, kept while the user signs in.
type AuthParams struct {
	ClientID      string   `json:"client_id"`
	RedirectURI   string   `json:"redirect_uri"`
	State         string   `json:"state,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
	CodeChallenge string   `json:"code_challenge"`
	Scopes        []string `json:"scopes"`
	Resource      string   `json:"resource,omitempty"`
	Prompt        string   `json:"prompt,omitempty"`
	MaxAge        *int64   `json:"max_age,omitempty"`
	// For kind "account": where to send the browser after login.
	ReturnTo string `json:"return_to,omitempty"`
	// For kind "account": the hash of an email link this sign-in confirms, for an account
	// without a password (see confirmMode).
	ConfirmEmail string `json:"confirm_email,omitempty"`
}

type Interaction struct {
	IDHash            string
	Kind              string // "authorize" or "account"
	Params            AuthParams
	BrowserHash       string
	CSRF              string
	UpstreamID        string
	UpstreamStateHash string
	UpstreamNonce     string
	UpstreamVerifier  string
	UserID            string
	SessionHash       string
	PendingUserID     string // password accepted, second factor still to come
	PendingAMR        string
	CreatedAt         int64
	ExpiresAt         int64
	CompletedAt       *int64
}

const interactionCols = `id_hash, kind, params, browser_hash, csrf, upstream_id, upstream_state_hash, upstream_nonce, upstream_verifier, user_id, session_hash, created_at, expires_at, completed_at, pending_user_id, pending_amr`

func scanInteraction(row interface{ Scan(...any) error }) (*Interaction, error) {
	var x Interaction
	var params string
	var completed sql.NullInt64
	err := row.Scan(&x.IDHash, &x.Kind, &params, &x.BrowserHash, &x.CSRF, &x.UpstreamID, &x.UpstreamStateHash, &x.UpstreamNonce, &x.UpstreamVerifier, &x.UserID, &x.SessionHash, &x.CreatedAt, &x.ExpiresAt, &completed, &x.PendingUserID, &x.PendingAMR)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if completed.Valid {
		x.CompletedAt = &completed.Int64
	}
	return &x, json.Unmarshal([]byte(params), &x.Params)
}

// CreateInteraction stores a pending login/consent and returns its (unhashed) ID.
func (s *Store) CreateInteraction(ctx context.Context, kind string, p AuthParams, browserHash string, ttl time.Duration) (string, *Interaction, error) {
	id := NewSecret()
	t := now()
	x := &Interaction{IDHash: Hash(id), Kind: kind, Params: p, BrowserHash: browserHash, CSRF: NewSecret(), CreatedAt: t, ExpiresAt: t + int64(ttl.Seconds())}
	_, err := s.db.ExecContext(ctx, `INSERT INTO interactions (`+interactionCols+`) VALUES (?, ?, ?, ?, ?, '', '', '', '', '', '', ?, ?, NULL, '', '')`,
		x.IDHash, kind, jsonText(p), browserHash, x.CSRF, t, x.ExpiresAt)
	return id, x, err
}

// PendingInteraction returns a live, unfinished interaction by its ID.
func (s *Store) PendingInteraction(ctx context.Context, id string) (*Interaction, error) {
	return scanInteraction(s.db.QueryRowContext(ctx, `SELECT `+interactionCols+` FROM interactions WHERE id_hash = ? AND completed_at IS NULL AND expires_at > ?`, Hash(id), now()))
}

// InteractionByUpstreamState finds the interaction waiting for an upstream callback.
func (s *Store) InteractionByUpstreamState(ctx context.Context, state string) (*Interaction, error) {
	if state == "" {
		return nil, ErrNotFound
	}
	return scanInteraction(s.db.QueryRowContext(ctx, `SELECT `+interactionCols+` FROM interactions WHERE upstream_state_hash = ? AND completed_at IS NULL AND expires_at > ?`, Hash(state), now()))
}

func (s *Store) SetInteractionUpstream(ctx context.Context, idHash, upstreamID, state, nonce, verifier string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE interactions SET upstream_id = ?, upstream_state_hash = ?, upstream_nonce = ?, upstream_verifier = ? WHERE id_hash = ?`,
		upstreamID, Hash(state), nonce, verifier, idHash)
	return err
}

// SetInteractionUser records who signed in; the upstream state can't be replayed after this.
func (s *Store) SetInteractionUser(ctx context.Context, idHash, userID, sessionHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE interactions SET user_id = ?, session_hash = ?, upstream_state_hash = '', upstream_verifier = '', pending_user_id = '', pending_amr = '' WHERE id_hash = ?`, userID, sessionHash, idHash)
	return err
}

// CompleteInteraction marks an interaction finished; it returns false if it already was.
func (s *Store) CompleteInteraction(ctx context.Context, idHash string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE interactions SET completed_at = ? WHERE id_hash = ? AND completed_at IS NULL`, now(), idHash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ---- authorization codes ----------------------------------------------------------------

type AuthCode struct {
	CodeHash      string
	ClientID      string
	UserID        string
	SessionHash   string
	RedirectURI   string
	CodeChallenge string
	Scopes        []string
	Resource      string
	Nonce         string
	AuthTime      int64
	AMR           string
	ExpiresAt     int64
	UsedAt        *int64
	GrantID       string
}

// CreateCode stores an authorization code and returns its (unhashed) value.
func (s *Store) CreateCode(ctx context.Context, c *AuthCode, ttl time.Duration) (string, error) {
	code := NewSecret()
	t := now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_codes (code_hash, client_id, user_id, session_hash, redirect_uri, code_challenge, scopes, resource, nonce, auth_time, created_at, expires_at, amr)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		Hash(code), c.ClientID, c.UserID, c.SessionHash, c.RedirectURI, c.CodeChallenge, jsonText(c.Scopes), c.Resource, c.Nonce, c.AuthTime, t, t+int64(ttl.Seconds()), c.AMR)
	return code, err
}

func (s *Store) Code(ctx context.Context, code string) (*AuthCode, error) {
	var c AuthCode
	var scopes string
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT code_hash, client_id, user_id, session_hash, redirect_uri, code_challenge, scopes, resource, nonce, auth_time, expires_at, used_at, grant_id, amr FROM auth_codes WHERE code_hash = ?`, Hash(code)).
		Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.SessionHash, &c.RedirectURI, &c.CodeChallenge, &scopes, &c.Resource, &c.Nonce, &c.AuthTime, &c.ExpiresAt, &used, &c.GrantID, &c.AMR)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if used.Valid {
		c.UsedAt = &used.Int64
	}
	return &c, json.Unmarshal([]byte(scopes), &c.Scopes)
}

// ---- grants and refresh tokens ----------------------------------------------------------

// Grant is one user's authorization of one client (for one resource): a refresh-token family.
type Grant struct {
	ID                string   `json:"id"`
	ClientID          string   `json:"client_id"`
	UserID            string   `json:"user_id"`
	Resource          string   `json:"resource"`
	Scopes            []string `json:"scopes"`
	AuthTime          int64    `json:"auth_time"`
	CreatedAt         int64    `json:"created_at"`
	LastUsedAt        int64    `json:"last_used_at"`
	AbsoluteExpiresAt int64    `json:"expires_at"`
	RevokedAt         *int64   `json:"revoked_at,omitempty"`
	RevokedReason     string   `json:"revoked_reason,omitempty"`
}

const grantCols = `id, client_id, user_id, resource, scopes, auth_time, created_at, last_used_at, absolute_expires_at, revoked_at, revoked_reason`

func scanGrant(row interface{ Scan(...any) error }) (*Grant, error) {
	var g Grant
	var scopes string
	var revoked sql.NullInt64
	err := row.Scan(&g.ID, &g.ClientID, &g.UserID, &g.Resource, &scopes, &g.AuthTime, &g.CreatedAt, &g.LastUsedAt, &g.AbsoluteExpiresAt, &revoked, &g.RevokedReason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if revoked.Valid {
		g.RevokedAt = &revoked.Int64
	}
	return &g, json.Unmarshal([]byte(scopes), &g.Scopes)
}

// RedeemCode atomically marks a code used and creates the grant and first refresh token.
// It returns ErrNotFound if the code was already used (a race with another redemption).
func (s *Store) RedeemCode(ctx context.Context, c *AuthCode, absolute, sliding time.Duration) (*Grant, string, error) {
	t := now()
	g := &Grant{ID: NewID(), ClientID: c.ClientID, UserID: c.UserID, Resource: c.Resource, Scopes: c.Scopes, AuthTime: c.AuthTime, CreatedAt: t, LastUsedAt: t, AbsoluteExpiresAt: t + int64(absolute.Seconds())}
	refresh := NewSecret()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE auth_codes SET used_at = ?, grant_id = ? WHERE code_hash = ? AND used_at IS NULL`, t, g.ID, c.CodeHash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO grants (`+grantCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '')`,
			g.ID, g.ClientID, g.UserID, g.Resource, jsonText(g.Scopes), g.AuthTime, t, t, g.AbsoluteExpiresAt); err != nil {
			return err
		}
		return insertRefresh(ctx, tx, refresh, g, sliding)
	})
	return g, refresh, err
}

func insertRefresh(ctx context.Context, tx *sql.Tx, token string, g *Grant, sliding time.Duration) error {
	t := now()
	exp := min(t+int64(sliding.Seconds()), g.AbsoluteExpiresAt)
	_, err := tx.ExecContext(ctx, `INSERT INTO refresh_tokens (token_hash, grant_id, created_at, expires_at) VALUES (?, ?, ?, ?)`, Hash(token), g.ID, t, exp)
	return err
}

func (s *Store) Grant(ctx context.Context, id string) (*Grant, error) {
	return scanGrant(s.db.QueryRowContext(ctx, `SELECT `+grantCols+` FROM grants WHERE id = ?`, id))
}

type GrantFilter struct {
	UserID   string
	ClientID string
	All      bool // include revoked and expired
}

func (s *Store) Grants(ctx context.Context, f GrantFilter) ([]*Grant, error) {
	q := `SELECT ` + grantCols + ` FROM grants WHERE 1 = 1`
	var args []any
	if !f.All {
		q += ` AND revoked_at IS NULL AND absolute_expires_at > ?`
		args = append(args, now())
	}
	if f.UserID != "" {
		q += ` AND user_id = ?`
		args = append(args, f.UserID)
	}
	if f.ClientID != "" {
		q += ` AND client_id = ?`
		args = append(args, f.ClientID)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY last_used_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// RevokeGrant revokes a grant (its refresh tokens stop working). With userID set, only
// that user's grant is touched. It reports whether anything changed.
func (s *Store) RevokeGrant(ctx context.Context, id, userID, reason string) (bool, error) {
	q := `UPDATE grants SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL`
	args := []any{now(), reason, id}
	if userID != "" {
		q += ` AND user_id = ?`
		args = append(args, userID)
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RefreshState is what the token endpoint needs to decide on a refresh token.
type RefreshState struct {
	Grant     *Grant
	ExpiresAt int64
	Used      bool
}

func (s *Store) RefreshToken(ctx context.Context, token string) (*RefreshState, error) {
	var grantID string
	var exp int64
	var used sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT grant_id, expires_at, used_at FROM refresh_tokens WHERE token_hash = ?`, Hash(token)).Scan(&grantID, &exp, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	g, err := s.Grant(ctx, grantID)
	if err != nil {
		return nil, err
	}
	return &RefreshState{Grant: g, ExpiresAt: min(exp, g.AbsoluteExpiresAt), Used: used.Valid}, nil
}

// ErrReused means the refresh token had already been used: the family must be revoked.
var ErrReused = errors.New("refresh token reused")

// RotateRefresh atomically retires a refresh token and issues its successor.
func (s *Store) RotateRefresh(ctx context.Context, token string, g *Grant, sliding time.Duration) (string, error) {
	next := NewSecret()
	t := now()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`, t, Hash(token))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrReused
		}
		if _, err := tx.ExecContext(ctx, `UPDATE grants SET last_used_at = ? WHERE id = ?`, t, g.ID); err != nil {
			return err
		}
		return insertRefresh(ctx, tx, next, g, sliding)
	})
	return next, err
}

// ---- consents ----------------------------------------------------------------------------

// HasConsent reports whether the user already approved these scopes for this client/resource.
func (s *Store) HasConsent(ctx context.Context, userID, clientID, resource string, scopes []string) (bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT scopes FROM consents WHERE user_id = ? AND client_id = ? AND resource = ?`, userID, clientID, resource).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var granted []string
	if err := json.Unmarshal([]byte(raw), &granted); err != nil {
		return false, err
	}
	have := map[string]bool{}
	for _, s := range granted {
		have[s] = true
	}
	for _, s := range scopes {
		if !have[s] {
			return false, nil
		}
	}
	return true, nil
}

func (s *Store) SaveConsent(ctx context.Context, userID, clientID, resource string, scopes []string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO consents (user_id, client_id, resource, scopes, granted_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (user_id, client_id, resource) DO UPDATE SET scopes = excluded.scopes, granted_at = excluded.granted_at`,
		userID, clientID, resource, jsonText(scopes), now())
	return err
}

// ForgetConsent removes remembered consent, e.g. when the user disconnects an app.
func (s *Store) ForgetConsent(ctx context.Context, userID, clientID, resource string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM consents WHERE user_id = ? AND client_id = ? AND resource = ?`, userID, clientID, resource)
	return err
}

// ---- dynamically registered clients --------------------------------------------------------

type DCRClient struct {
	ClientID   string
	SecretHash string
	Metadata   json.RawMessage
	CreatedAt  int64
}

func (s *Store) CountDCRClients(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM dcr_clients`).Scan(&n)
	return n, err
}

func (s *Store) CreateDCRClient(ctx context.Context, c *DCRClient) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO dcr_clients (client_id, secret_hash, metadata, created_at) VALUES (?, ?, ?, ?)`, c.ClientID, c.SecretHash, string(c.Metadata), now())
	return err
}

func (s *Store) DCRClient(ctx context.Context, id string) (*DCRClient, error) {
	var c DCRClient
	var meta string
	err := s.db.QueryRowContext(ctx, `SELECT client_id, secret_hash, metadata, created_at FROM dcr_clients WHERE client_id = ?`, id).Scan(&c.ClientID, &c.SecretHash, &meta, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	c.Metadata = json.RawMessage(meta)
	return &c, err
}

// ---- client metadata document cache --------------------------------------------------------

func (s *Store) CachedCIMD(ctx context.Context, clientID string) ([]byte, error) {
	var doc string
	err := s.db.QueryRowContext(ctx, `SELECT document FROM cimd_cache WHERE client_id = ? AND expires_at > ?`, clientID, now()).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return []byte(doc), err
}

func (s *Store) CacheCIMD(ctx context.Context, clientID string, doc []byte, ttl time.Duration) error {
	t := now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO cimd_cache (client_id, document, fetched_at, expires_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (client_id) DO UPDATE SET document = excluded.document, fetched_at = excluded.fetched_at, expires_at = excluded.expires_at`,
		clientID, string(doc), t, t+int64(ttl.Seconds()))
	return err
}

// ---- audit log -----------------------------------------------------------------------------

type AuditEvent struct {
	ID       int64          `json:"id"`
	TS       int64          `json:"ts"`
	Event    string         `json:"event"`
	ClientID string         `json:"client_id,omitempty"`
	UserID   string         `json:"user_id,omitempty"`
	Resource string         `json:"resource,omitempty"`
	GrantID  string         `json:"grant_id,omitempty"`
	IP       string         `json:"ip,omitempty"`
	Detail   map[string]any `json:"detail,omitempty"`
}

func (s *Store) Audit(ctx context.Context, e *AuditEvent) error {
	detail := ""
	if len(e.Detail) > 0 {
		detail = jsonText(e.Detail)
	}
	_, err := s.db.ExecContext(context.WithoutCancel(ctx), `INSERT INTO audit (ts, event, client_id, user_id, resource, grant_id, ip, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		now(), e.Event, e.ClientID, e.UserID, e.Resource, e.GrantID, e.IP, detail)
	return err
}

func (s *Store) AuditEvents(ctx context.Context, event string, limit int) ([]*AuditEvent, error) {
	q := `SELECT id, ts, event, client_id, user_id, resource, grant_id, ip, detail FROM audit`
	var args []any
	if event != "" {
		q += ` WHERE event = ?`
		args = append(args, event)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEvent
	for rows.Next() {
		var e AuditEvent
		var detail string
		if err := rows.Scan(&e.ID, &e.TS, &e.Event, &e.ClientID, &e.UserID, &e.Resource, &e.GrantID, &e.IP, &detail); err != nil {
			return nil, err
		}
		if detail != "" {
			json.Unmarshal([]byte(detail), &e.Detail)
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// Prune deletes expired, finished state. Run it periodically.
// PruneOptions are the configurable parts of Prune.
type PruneOptions struct {
	// UnverifiedAfter removes password sign-ups that were never usable, this long after
	// they were made (0 keeps them): address never confirmed, never signed in, and nothing
	// attached (no session, grant, passkey, linked provider, or link still valid, such as
	// an invite).
	UnverifiedAfter time.Duration
	// DCRIdle removes registered clients that haven't been used for this long.
	DCRIdle time.Duration
}

func (s *Store) Prune(ctx context.Context, o PruneOptions) error {
	t := now()
	if o.DCRIdle <= 0 {
		o.DCRIdle = 90 * 24 * time.Hour
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM dcr_clients WHERE used_at < ?`, t-int64(o.DCRIdle.Seconds())); err != nil {
		return err
	}
	if o.UnverifiedAfter > 0 {
		// A valid invite keeps a sign-up. Other links can be asked for again and again (by
		// anyone, or by whoever made the sign-up), so they would keep a squat on an address
		// forever: one keeps it only while it is new (an hour, for someone confirming late)
		// and only within a hard limit on the account's age (30 days past the usual).
		if _, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE upstream = 'local' AND email_verified = 0 AND last_login_at = 0 AND created_at < ?
			AND NOT EXISTS (SELECT 1 FROM identities i WHERE i.user_id = users.id)
			AND NOT EXISTS (SELECT 1 FROM sessions x WHERE x.user_id = users.id)
			AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.user_id = users.id)
			AND NOT EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = users.id)
			AND NOT EXISTS (SELECT 1 FROM email_tokens e WHERE e.user_id = users.id AND e.expires_at > ? AND e.used_at IS NULL
				AND (e.kind = 'invite' OR (e.created_at > ? AND users.created_at > ?)))`,
			t-int64(o.UnverifiedAfter.Seconds()), t, t-3600, t-int64(o.UnverifiedAfter.Seconds())-30*86400); err != nil {
			return err
		}
	}
	stmts := []string{
		`DELETE FROM interactions WHERE expires_at < ?`,
		`DELETE FROM auth_codes WHERE expires_at < ? - 86400`,
		`DELETE FROM sessions WHERE expires_at < ? OR revoked_at < ? - 86400`,
		`DELETE FROM refresh_tokens WHERE expires_at < ?`,
		`DELETE FROM cimd_cache WHERE expires_at < ?`,
		`DELETE FROM challenges WHERE expires_at < ?`,
		`DELETE FROM email_tokens WHERE expires_at < ? - 86400`,
		`DELETE FROM login_throttle WHERE locked_until < ? AND updated_at < ? - 86400`,
		`DELETE FROM login_sources WHERE last_ok_at < ? - 7776000`,
		// Registered clients never used within a day (idle ones above).
		`DELETE FROM dcr_clients WHERE used_at IS NULL AND created_at < ? - 86400`,
		`DELETE FROM audit WHERE ts < ? - 31536000`, // a year of audit history
	}
	for _, q := range stmts {
		args := []any{t}
		if strings.Count(q, "?") == 2 {
			args = append(args, t)
		}
		if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

// SessionByHash returns a live session by its stored hash.
func (s *Store) SessionByHash(ctx context.Context, idHash string) (*Session, error) {
	return scanSession(s.db.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE id_hash = ? AND revoked_at IS NULL AND expires_at > ?`, idHash, now()))
}
