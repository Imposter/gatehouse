// Package store keeps Gatehouse's state in a SQL database through GORM: SQLite (the
// default, a file next to the server) or PostgreSQL. The schema is the models in models.go,
// and its changes are the migrations in schema.go. Every bearer secret (session ID,
// interaction ID, authorization code, refresh token, email link) is stored only as its
// SHA-256 hash.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrNotFound = errors.New("not found")

// NewSecret returns 256 bits of randomness, base64url encoded.
func NewSecret() string { return randomString(32) }

// NewID returns a shorter random identifier (not a bearer secret).
func NewID() string { return randomString(16) }

// randomString is n random bytes, base64url encoded. It never starts with "-", so an ID or
// secret on a command line is never read as a flag: a first byte whose top six bits encode
// "-" (index 62) is drawn again, which keeps the remaining values uniform and costs under
// 0.03 bits.
func randomString(n int) string {
	b := make([]byte, n)
	for {
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		if b[0]>>2 != 62 {
			return base64.RawURLEncoding.EncodeToString(b)
		}
	}
}

// Hash is how secrets are stored and looked up.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func now() int64 { return time.Now().Unix() }

// DefaultRealm is the realm of a configuration without realms, and of every row written
// before realms existed.
const DefaultRealm = "default"

// Store is the database, seen from one realm: every query is limited to the realm's rows,
// and every row it writes is the realm's. Open returns the default realm; Realm gives the
// others, over the same connections.
type Store struct {
	db       *gorm.DB
	kind     string
	realm    string
	accounts *accountLocks
	events   EventRouter // nil: audit events go to no webhook
}

// Realm returns the store limited to realm id.
func (s *Store) Realm(id string) *Store {
	c := *s
	c.realm = id
	return &c
}

// RealmID is the realm this store reads and writes.
func (s *Store) RealmID() string { return s.realm }

// q is the database handle for one call.
func (s *Store) q(ctx context.Context) *gorm.DB { return s.db.WithContext(ctx) }

// upsert inserts a row, or on a conflict over the key columns updates the other columns.
func upsert(key []string, update ...string) clause.OnConflict {
	cols := make([]clause.Column, len(key))
	for i, k := range key {
		cols[i] = clause.Column{Name: k}
	}
	return clause.OnConflict{Columns: cols, DoUpdates: clause.AssignmentColumns(update)}
}

// ---- users -----------------------------------------------------------------------------

func (s *Store) User(ctx context.Context, id string) (*User, error) {
	var u User
	if err := s.q(ctx).Take(&u, "id = ? AND realm = ?", id, s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &u, nil
}

func (s *Store) Users(ctx context.Context, query string) ([]*User, error) {
	q := s.q(ctx).Where("realm = ?", s.realm).Order("last_login_at DESC")
	if query != "" {
		q = q.Where("id = ? OR email = ? OR upstream_sub = ?", query, strings.ToLower(query), query)
	}
	var out []*User
	return out, q.Find(&out).Error
}

// SetUserDisabled disables or enables a user. Disabling also ends their sessions and grants.
func (s *Store) SetUserDisabled(ctx context.Context, id string, disabled bool) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		res := tx.Model(&User{}).Where("id = ? AND realm = ?", id, s.realm).Update("disabled", disabled)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		if disabled {
			// The clients hear that the user's sessions and grants ended.
			if err := s.logoutUser(tx, id, ""); err != nil {
				return err
			}
			t := now()
			if err := tx.Model(&Session{}).Where("user_id = ? AND revoked_at IS NULL", id).Update("revoked_at", t).Error; err != nil {
				return err
			}
			if err := tx.Model(&Grant{}).Where("user_id = ? AND revoked_at IS NULL", id).
				Updates(map[string]any{"revoked_at": t, "revoked_reason": "user_disabled"}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- sessions --------------------------------------------------------------------------

// CreateSession starts a browser SSO session and returns its (unhashed) ID for the cookie.
func (s *Store) CreateSession(ctx context.Context, userID, upstream, amr, userAgent, ip string, maxTTL time.Duration) (string, *Session, error) {
	id := NewSecret()
	t := now()
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	x := &Session{IDHash: Hash(id), Realm: s.realm, UserID: userID, CSRF: NewSecret(), Upstream: upstream, AuthTime: t, CreatedAt: t, LastSeenAt: t, ExpiresAt: t + int64(maxTTL.Seconds()), UserAgent: userAgent, IP: ip, AMR: amr}
	return id, x, s.q(ctx).Omit(clause.Associations).Create(x).Error
}

// CreateImpersonation starts a session for userID that adminID (a console user) signs in
// to as the user, for ttl. It counts as a sign-in now, by no method of the user's.
func (s *Store) CreateImpersonation(ctx context.Context, userID, adminID, userAgent, ip string, ttl time.Duration) (string, *Session, error) {
	id := NewSecret()
	t := now()
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	x := &Session{IDHash: Hash(id), Realm: s.realm, UserID: userID, CSRF: NewSecret(), Upstream: "impersonation", AuthTime: t, CreatedAt: t, LastSeenAt: t,
		ExpiresAt: t + int64(ttl.Seconds()), UserAgent: userAgent, IP: ip, ImpersonatorID: adminID}
	return id, x, s.q(ctx).Omit(clause.Associations).Create(x).Error
}

// ActiveSession returns a live session by its cookie value, and refreshes its idle timer.
func (s *Store) ActiveSession(ctx context.Context, cookie string, idle time.Duration) (*Session, *User, error) {
	if cookie == "" {
		return nil, nil, ErrNotFound
	}
	t := now()
	var x Session
	err := s.q(ctx).Take(&x, "id_hash = ? AND realm = ? AND revoked_at IS NULL AND expires_at > ? AND last_seen_at > ?", Hash(cookie), s.realm, t, t-int64(idle.Seconds())).Error
	if err != nil {
		return nil, nil, notFound(err)
	}
	u, err := s.User(ctx, x.UserID)
	if err != nil {
		return nil, nil, err
	}
	if u.Disabled {
		return nil, nil, ErrNotFound
	}
	if t-x.LastSeenAt > 60 {
		s.q(ctx).Model(&Session{}).Where("id_hash = ?", x.IDHash).Update("last_seen_at", t)
	}
	return &x, u, nil
}

func (s *Store) UserSessions(ctx context.Context, userID string) ([]*Session, error) {
	var out []*Session
	err := s.q(ctx).Where("user_id = ? AND realm = ? AND revoked_at IS NULL AND expires_at > ?", userID, s.realm, now()).Order("last_seen_at DESC").Find(&out).Error
	return out, err
}

// SessionByHash returns a live session by its stored hash.
func (s *Store) SessionByHash(ctx context.Context, idHash string) (*Session, error) {
	var x Session
	if err := s.q(ctx).Take(&x, "id_hash = ? AND realm = ? AND revoked_at IS NULL AND expires_at > ?", idHash, s.realm, now()).Error; err != nil {
		return nil, notFound(err)
	}
	return &x, nil
}

// RevokeSession ends a session. With userID set, only that user's session is touched. The
// clients the session gave ID tokens to are sent a back-channel logout.
func (s *Store) RevokeSession(ctx context.Context, idHash, userID string) (bool, error) {
	changed := false
	err := s.tx(ctx, func(tx *gorm.DB) error {
		q := tx.Model(&Session{}).Where("id_hash = ? AND realm = ? AND revoked_at IS NULL", idHash, s.realm)
		if userID != "" {
			q = q.Where("user_id = ?", userID)
		}
		res := q.Update("revoked_at", now())
		if res.Error != nil {
			return res.Error
		}
		if changed = res.RowsAffected > 0; !changed {
			return nil
		}
		return s.queueSessionLogouts(tx, "session_hash = ?", idHash)
	})
	return changed, err
}

// RevokeOtherSessions ends every session of the user except keepHash (after a password
// change, say), with a back-channel logout for each.
func (s *Store) RevokeOtherSessions(ctx context.Context, userID, keepHash string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		var hashes []string
		if err := tx.Model(&Session{}).Where("user_id = ? AND id_hash <> ? AND revoked_at IS NULL", userID, keepHash).Pluck("id_hash", &hashes).Error; err != nil {
			return err
		}
		if len(hashes) == 0 {
			return nil
		}
		if err := tx.Model(&Session{}).Where("id_hash IN ?", hashes).Update("revoked_at", now()).Error; err != nil {
			return err
		}
		return s.queueSessionLogouts(tx, "session_hash IN ?", hashes)
	})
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
	// For kind "device": the hash of the device code the user is approving.
	DeviceCode string `json:"device_code,omitempty"`
	// ResponseMode is "" (query) or "jwt" (JARM: the response is a signed JWT).
	ResponseMode string `json:"response_mode,omitempty"`
	// ResponseAlg signs a JARM response.
	ResponseAlg string `json:"response_alg,omitempty"`
	// DPoPJKT binds the code to a DPoP key (RFC 9449 §10).
	DPoPJKT string `json:"dpop_jkt,omitempty"`
	// UILocales is the app's preferred languages for the pages (OpenID Connect ui_locales):
	// well-formed BCP 47 tags, space-separated, most preferred first.
	UILocales string `json:"ui_locales,omitempty"`
	// Organization is the organization the request names (its ID or slug), OrgID the one
	// the sign-in is for once chosen.
	Organization string `json:"organization,omitempty"`
	OrgID        string `json:"org_id,omitempty"`
	// PickOrg: the user is choosing the organization (the interaction's organization page).
	PickOrg bool `json:"pick_org,omitempty"`
	// ACRValues are the acr levels asked for (acr_values, or the claims parameter), most
	// preferred first; with ACREssential one of them must be reached.
	ACRValues    []string `json:"acr_values,omitempty"`
	ACREssential bool     `json:"acr_essential,omitempty"`
	// Attestation is what the app that signs the user in proved about itself, for kind
	// "in_app": AttestationVerified, or why not. "" when the client doesn't ask for it.
	Attestation string `json:"attestation,omitempty"`
	// StepUp: the user signed in already, and only a second factor reaching ACR is left.
	StepUp *StepUp `json:"step_up,omitempty"`
	// SAML: for kind "saml", the SAML service provider's request being answered.
	SAML *SAMLParams `json:"saml,omitempty"`
}

// SAMLParams is a SAML sign-in request (an AuthnRequest, or an IdP-initiated sign-in),
// validated: where the response goes and what it answers.
type SAMLParams struct {
	EntityID   string `json:"entity_id"`
	ACSURL     string `json:"acs_url"`
	RequestID  string `json:"request_id,omitempty"` // "" for an IdP-initiated sign-in
	RelayState string `json:"relay_state,omitempty"`
	ForceAuthn bool   `json:"force_authn,omitempty"`
}

// StepUp is a sign-in that is stepped up to an acr level: Method is how the session being
// stepped up signed in (its upstream: local, passkey, email or a provider).
type StepUp struct {
	ACR    string `json:"acr"`
	Method string `json:"method"`
}

// CreateInteraction stores a pending login/consent and returns its (unhashed) ID.
func (s *Store) CreateInteraction(ctx context.Context, kind string, p AuthParams, browserHash string, ttl time.Duration) (string, *Interaction, error) {
	id := NewSecret()
	t := now()
	x := &Interaction{IDHash: Hash(id), Realm: s.realm, Kind: kind, Params: p, BrowserHash: browserHash, CSRF: NewSecret(), CreatedAt: t, ExpiresAt: t + int64(ttl.Seconds())}
	return id, x, s.q(ctx).Create(x).Error
}

func (s *Store) interaction(ctx context.Context, where string, args ...any) (*Interaction, error) {
	var x Interaction
	if err := s.q(ctx).Where("realm = ?", s.realm).Where(where, args...).Take(&x).Error; err != nil {
		return nil, notFound(err)
	}
	return &x, nil
}

// PendingInteraction returns a live, unfinished interaction by its ID.
func (s *Store) PendingInteraction(ctx context.Context, id string) (*Interaction, error) {
	return s.interaction(ctx, "id_hash = ? AND completed_at IS NULL AND expires_at > ?", Hash(id), now())
}

// InteractionByUpstreamState finds the interaction waiting for an upstream callback.
func (s *Store) InteractionByUpstreamState(ctx context.Context, state string) (*Interaction, error) {
	if state == "" {
		return nil, ErrNotFound
	}
	return s.interaction(ctx, "upstream_state_hash = ? AND completed_at IS NULL AND expires_at > ?", Hash(state), now())
}

// updateInteraction sets the named columns. Here and elsewhere in the store, updates name
// their columns in a map because GORM skips zero values in a struct (clearing a column
// needs the map).
func (s *Store) updateInteraction(ctx context.Context, idHash string, set map[string]any) error {
	return s.q(ctx).Model(&Interaction{}).Where("id_hash = ? AND realm = ?", idHash, s.realm).Updates(set).Error
}

func (s *Store) SetInteractionUpstream(ctx context.Context, idHash, upstreamID, state, nonce, verifier string) error {
	return s.updateInteraction(ctx, idHash, map[string]any{
		"upstream_id": upstreamID, "upstream_state_hash": Hash(state), "upstream_nonce": nonce, "upstream_verifier": verifier,
	})
}

// SetInteractionUser records who signed in; the upstream state can't be replayed after this.
func (s *Store) SetInteractionUser(ctx context.Context, idHash, userID, sessionHash string) error {
	return s.updateInteraction(ctx, idHash, map[string]any{
		"user_id": userID, "session_hash": sessionHash, "upstream_state_hash": "", "upstream_verifier": "", "pending_user_id": "", "pending_amr": "",
	})
}

// SetInteractionPending records that the password was right and a second factor is due.
// SetInteractionParams replaces a pending interaction's parameters (the organization a
// sign-in is for, once chosen).
func (s *Store) SetInteractionParams(ctx context.Context, idHash string, p AuthParams) error {
	return s.q(ctx).Exec(`UPDATE interactions SET params = ? WHERE id_hash = ? AND realm = ? AND completed_at IS NULL`, jsonText(p), idHash, s.realm).Error
}

func (s *Store) SetInteractionPending(ctx context.Context, idHash, userID, amr string) error {
	return s.updateInteraction(ctx, idHash, map[string]any{"pending_user_id": userID, "pending_amr": amr})
}

// SetInteractionDirectory records the directory (LDAP provider) whose password signed the
// interaction's user in, for the session once the second step is done.
func (s *Store) SetInteractionDirectory(ctx context.Context, idHash, provider string) error {
	return s.updateInteraction(ctx, idHash, map[string]any{"upstream_id": provider})
}

// CompleteInteraction marks an interaction finished; it returns false if it already was.
func (s *Store) CompleteInteraction(ctx context.Context, idHash string) (bool, error) {
	res := s.q(ctx).Model(&Interaction{}).Where("id_hash = ? AND realm = ? AND completed_at IS NULL", idHash, s.realm).Update("completed_at", now())
	return res.RowsAffected > 0, res.Error
}

// ---- authorization codes ----------------------------------------------------------------

// CreateCode stores an authorization code and returns its (unhashed) value.
func (s *Store) CreateCode(ctx context.Context, c *AuthCode, ttl time.Duration) (string, error) {
	code := NewSecret()
	t := now()
	row := *c
	row.Realm = s.realm
	row.CodeHash, row.CreatedAt, row.ExpiresAt, row.UsedAt, row.GrantID = Hash(code), t, t+int64(ttl.Seconds()), nil, ""
	return code, s.q(ctx).Create(&row).Error
}

func (s *Store) Code(ctx context.Context, code string) (*AuthCode, error) {
	var c AuthCode
	if err := s.q(ctx).Take(&c, "code_hash = ? AND realm = ?", Hash(code), s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &c, nil
}

// ---- grants and refresh tokens ----------------------------------------------------------

// RedeemCode atomically marks a code used and creates the grant and first refresh token.
// It returns ErrNotFound if the code was already used (a race with another redemption).
// dpopJKT, if set, binds the grant's refresh tokens to that DPoP key.
func (s *Store) RedeemCode(ctx context.Context, c *AuthCode, dpopJKT string, absolute, sliding time.Duration) (*Grant, string, error) {
	t := now()
	g := &Grant{ID: NewID(), Realm: s.realm, ClientID: c.ClientID, UserID: c.UserID, Resource: c.Resource, Scopes: c.Scopes, AuthTime: c.AuthTime, CreatedAt: t, LastUsedAt: t, AbsoluteExpiresAt: t + int64(absolute.Seconds()), DPoPJKT: dpopJKT, OrgID: c.OrgID, AMR: c.AMR, Attested: c.Attested}
	refresh := NewSecret()
	err := s.tx(ctx, func(tx *gorm.DB) error {
		res := tx.Model(&AuthCode{}).Where("code_hash = ? AND realm = ? AND used_at IS NULL", c.CodeHash, s.realm).Updates(map[string]any{"used_at": t, "grant_id": g.ID})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		if err := tx.Omit(clause.Associations).Create(g).Error; err != nil {
			return err
		}
		return insertRefresh(tx, refresh, g, sliding)
	})
	return g, refresh, err
}

func insertRefresh(tx *gorm.DB, token string, g *Grant, sliding time.Duration) error {
	t := now()
	return tx.Omit(clause.Associations).Create(&refreshToken{TokenHash: Hash(token), GrantID: g.ID, CreatedAt: t, ExpiresAt: min(t+int64(sliding.Seconds()), g.AbsoluteExpiresAt)}).Error
}

func (s *Store) Grant(ctx context.Context, id string) (*Grant, error) {
	var g Grant
	if err := s.q(ctx).Take(&g, "id = ? AND realm = ?", id, s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &g, nil
}

type GrantFilter struct {
	UserID   string
	ClientID string
	All      bool // include revoked and expired
}

func (s *Store) Grants(ctx context.Context, f GrantFilter) ([]*Grant, error) {
	q := s.q(ctx).Where("realm = ?", s.realm).Order("last_used_at DESC")
	if !f.All {
		q = q.Where("revoked_at IS NULL AND absolute_expires_at > ?", now())
	}
	if f.UserID != "" {
		q = q.Where("user_id = ?", f.UserID)
	}
	if f.ClientID != "" {
		q = q.Where("client_id = ?", f.ClientID)
	}
	var out []*Grant
	return out, q.Find(&out).Error
}

// RevokeGrant revokes a grant (its refresh tokens stop working). With userID set, only
// that user's grant is touched. It reports whether anything changed.
//
// Unless the client itself revoked it (RevokedByClient), the client is also sent a
// back-channel logout of the user, and of each session of theirs that gave it ID tokens:
// the user disconnected the app, an administrator cut it off, or the grant was revoked
// because its tokens were replayed or its policy no longer allows the user.
func (s *Store) RevokeGrant(ctx context.Context, id, userID, reason string) (bool, error) {
	changed := false
	err := s.tx(ctx, func(tx *gorm.DB) error {
		var g Grant
		q := tx.Where("id = ? AND realm = ? AND revoked_at IS NULL", id, s.realm)
		if userID != "" {
			q = q.Where("user_id = ?", userID)
		}
		if err := q.Take(&g).Error; err != nil {
			if err = notFound(err); err == ErrNotFound {
				return nil
			}
			return err
		}
		if reason != RevokedByClient {
			if err := s.logoutUser(tx, g.UserID, g.ClientID); err != nil {
				return err
			}
		}
		res := tx.Model(&Grant{}).Where("id = ? AND revoked_at IS NULL", id).Updates(map[string]any{"revoked_at": now(), "revoked_reason": reason})
		changed = res.RowsAffected > 0
		return res.Error
	})
	return changed, err
}

// RevokedByClient is the reason of a grant the client revoked itself (RFC 7009).
const RevokedByClient = "revoked_by_client"

// RefreshState is what the token endpoint needs to decide on a refresh token.
type RefreshState struct {
	Grant     *Grant
	ExpiresAt int64
	Used      bool
}

func (s *Store) RefreshToken(ctx context.Context, token string) (*RefreshState, error) {
	var r refreshToken
	if err := s.q(ctx).Take(&r, "token_hash = ?", Hash(token)).Error; err != nil {
		return nil, notFound(err)
	}
	g, err := s.Grant(ctx, r.GrantID)
	if err != nil {
		return nil, err
	}
	return &RefreshState{Grant: g, ExpiresAt: min(r.ExpiresAt, g.AbsoluteExpiresAt), Used: r.UsedAt != nil}, nil
}

// ErrReused means the refresh token had already been used: the family must be revoked.
var ErrReused = errors.New("refresh token reused")

// RotateRefresh atomically retires a refresh token and issues its successor.
func (s *Store) RotateRefresh(ctx context.Context, token string, g *Grant, sliding time.Duration) (string, error) {
	next := NewSecret()
	t := now()
	err := s.tx(ctx, func(tx *gorm.DB) error {
		res := tx.Model(&refreshToken{}).Where("token_hash = ? AND used_at IS NULL", Hash(token)).Update("used_at", t)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrReused
		}
		if err := tx.Model(&Grant{}).Where("id = ?", g.ID).Update("last_used_at", t).Error; err != nil {
			return err
		}
		return insertRefresh(tx, next, g, sliding)
	})
	return next, err
}

// ---- consents ----------------------------------------------------------------------------

// HasConsent reports whether the user already approved these scopes for this client/resource.
func (s *Store) HasConsent(ctx context.Context, userID, clientID, resource string, scopes []string) (bool, error) {
	var c consent
	err := s.q(ctx).Take(&c, "user_id = ? AND client_id = ? AND resource = ?", userID, clientID, resource).Error
	if errors.Is(notFound(err), ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	have := map[string]bool{}
	for _, s := range c.Scopes {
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
	return s.q(ctx).Omit(clause.Associations).Clauses(upsert([]string{"user_id", "client_id", "resource"}, "scopes", "granted_at")).
		Create(&consent{UserID: userID, ClientID: clientID, Resource: resource, Scopes: scopes, GrantedAt: now()}).Error
}

// ForgetConsent removes remembered consent, e.g. when the user disconnects an app.
func (s *Store) ForgetConsent(ctx context.Context, userID, clientID, resource string) error {
	return s.q(ctx).Where("user_id = ? AND client_id = ? AND resource = ?", userID, clientID, resource).Delete(&consent{}).Error
}

// ---- dynamically registered clients --------------------------------------------------------

func (s *Store) DCRClient(ctx context.Context, id string) (*DCRClient, error) {
	var c DCRClient
	if err := s.q(ctx).Take(&c, "client_id = ? AND realm = ?", id, s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &c, nil
}

// DCRClientUsed records that a registered client completed an authorization.
func (s *Store) DCRClientUsed(ctx context.Context, clientID string) error {
	return s.q(ctx).Model(&DCRClient{}).Where("client_id = ? AND realm = ?", clientID, s.realm).Update("used_at", now()).Error
}

// ---- client metadata document cache --------------------------------------------------------

func (s *Store) CachedCIMD(ctx context.Context, clientID string) ([]byte, error) {
	var c cimdCache
	if err := s.q(ctx).Take(&c, "client_id = ? AND expires_at > ?", clientID, now()).Error; err != nil {
		return nil, notFound(err)
	}
	return []byte(c.Document), nil
}

func (s *Store) CacheCIMD(ctx context.Context, clientID string, doc []byte, ttl time.Duration) error {
	t := now()
	return s.q(ctx).Clauses(upsert([]string{"client_id"}, "document", "fetched_at", "expires_at")).
		Create(&cimdCache{ClientID: clientID, Document: string(doc), FetchedAt: t, ExpiresAt: t + int64(ttl.Seconds())}).Error
}

// ---- JWT IDs -------------------------------------------------------------------------------

// JTI kinds.
const (
	JTIAssertion = "assertion" // a client assertion, used once
	JTIRevoked   = "revoked"   // a revoked access token that has no grant
	JTIRequest   = "request"   // a request object (RFC 9101), used once
	JTIAttest    = "attest"    // an app attestation challenge, used once
	JTIDPoP      = "dpop"      // a DPoP proof (RFC 9449), used once; the "client" is the key's thumbprint
)

func (s *Store) jtiKey(kind, clientID, jti string) string {
	return Hash(s.realm + "\x00" + kind + "\x00" + clientID + "\x00" + jti)
}

// UseJTI records a client's JWT ID until expiresAt. It reports false if the ID was
// already recorded, which for a client assertion is a replay.
func (s *Store) UseJTI(ctx context.Context, kind, clientID, jti string, expiresAt int64) (bool, error) {
	res := s.q(ctx).Clauses(clause.OnConflict{DoNothing: true}).
		Create(&usedJTI{KeyHash: s.jtiKey(kind, clientID, jti), Realm: s.realm, Kind: kind, ExpiresAt: expiresAt})
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// JTIRecorded reports whether a JWT ID is recorded and hasn't expired.
func (s *Store) JTIRecorded(ctx context.Context, kind, clientID, jti string) (bool, error) {
	var n int64
	err := s.q(ctx).Model(&usedJTI{}).Where("key_hash = ? AND expires_at >= ?", s.jtiKey(kind, clientID, jti), now()).Count(&n).Error
	return n > 0, err
}

// ---- audit log -----------------------------------------------------------------------------

type AuditEvent struct {
	ID       int64  `json:"id"`
	Realm    string `json:"realm,omitempty"`
	TS       int64  `json:"ts"`
	Event    string `json:"event"`
	ClientID string `json:"client_id,omitempty"`
	UserID   string `json:"user_id,omitempty"`
	Resource string `json:"resource,omitempty"`
	GrantID  string `json:"grant_id,omitempty"`
	IP       string `json:"ip,omitempty"`
	// Detail is free-form: each event records its own particulars (who, how, why), and
	// readers of the audit log take them as they come.
	Detail map[string]any `json:"detail,omitempty"`
}

// Audit records an event in the audit log, and queues it for the webhooks that want it
// (see webhooks.go) in the same transaction. It is written even if ctx is done.
func (s *Store) Audit(ctx context.Context, e *AuditEvent) error {
	ctx = context.WithoutCancel(ctx)
	if e.TS == 0 {
		e.TS = now()
	}
	row := auditRow{TS: e.TS, Realm: s.realm, Event: e.Event, ClientID: e.ClientID, UserID: e.UserID, Resource: e.Resource, GrantID: e.GrantID, IP: e.IP}
	if len(e.Detail) > 0 {
		b, _ := json.Marshal(e.Detail)
		row.Detail = string(b)
	}
	var msgs []*WebhookMessage
	if s.events != nil {
		msgs = s.events.Route(ctx, s, e)
	}
	if len(msgs) == 0 {
		return s.db.WithContext(ctx).Create(&row).Error
	}
	hooks := webhookRows(s.realm, e.TS, msgs)
	return s.tx(ctx, func(tx *gorm.DB) error {
		row.ID = 0
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
		for i := range hooks {
			hooks[i].ID = 0
		}
		return tx.Create(&hooks).Error
	})
}

func (s *Store) AuditEvents(ctx context.Context, event string, limit int) ([]*AuditEvent, error) {
	return s.AuditPage(ctx, AuditFilter{Event: event, Limit: limit})
}

// AuditFilter selects audit events: of one event name, user, client and IP address (each
// when set), at or after Since and before Until (unix seconds, when set), older than the
// event Before (an ID, for the next page), at most Limit, newest first.
type AuditFilter struct {
	Event, UserID, ClientID, IP string
	Since, Until                int64
	Before                      int64
	Limit                       int
}

// AuditPage lists audit events, newest first.
func (s *Store) AuditPage(ctx context.Context, f AuditFilter) ([]*AuditEvent, error) {
	q := s.q(ctx).Where("realm = ?", s.realm).Order("id DESC").Limit(f.Limit)
	if f.Event != "" {
		q = q.Where("event = ?", f.Event)
	}
	if f.UserID != "" {
		q = q.Where("user_id = ?", f.UserID)
	}
	if f.ClientID != "" {
		q = q.Where("client_id = ?", f.ClientID)
	}
	if f.IP != "" {
		q = q.Where("ip = ?", f.IP)
	}
	if f.Since > 0 {
		q = q.Where("ts >= ?", f.Since)
	}
	if f.Until > 0 {
		q = q.Where("ts < ?", f.Until)
	}
	if f.Before > 0 {
		q = q.Where("id < ?", f.Before)
	}
	var rows []auditRow
	if err := q.Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*AuditEvent, 0, len(rows))
	for _, r := range rows {
		e := &AuditEvent{ID: r.ID, Realm: r.Realm, TS: r.TS, Event: r.Event, ClientID: r.ClientID, UserID: r.UserID, Resource: r.Resource, GrantID: r.GrantID, IP: r.IP}
		if r.Detail != "" {
			json.Unmarshal([]byte(r.Detail), &e.Detail)
		}
		out = append(out, e)
	}
	return out, nil
}

// ---- pruning -------------------------------------------------------------------------------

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

// Prune deletes expired, finished state. Run it periodically, for each realm: the realm's
// options apply to its own sign-ups and registered clients, and expired state goes whatever
// its realm.
func (s *Store) Prune(ctx context.Context, o PruneOptions) error {
	t := now()
	if o.DCRIdle <= 0 {
		o.DCRIdle = 90 * 24 * time.Hour
	}
	db := s.q(ctx)
	if err := db.Where("realm = ? AND used_at < ?", s.realm, t-int64(o.DCRIdle.Seconds())).Delete(&DCRClient{}).Error; err != nil {
		return err
	}
	if o.UnverifiedAfter > 0 {
		// A valid invite keeps a sign-up. Other links can be asked for again and again (by
		// anyone, or by whoever made the sign-up), so they would keep a squat on an address
		// forever: one keeps it only while it is new (an hour, for someone confirming late)
		// and only within a hard limit on the account's age (30 days past the usual).
		before := t - int64(o.UnverifiedAfter.Seconds())
		// READ COMMITTED on PostgreSQL: these deletes scan whole tables, which under
		// SERIALIZABLE would conflict with sign-ins running beside them. Nothing here reads
		// then writes, except that an invite sent at this very moment to an account being
		// pruned may come too late; it then fails on the missing user.
		err := s.txReadCommitted(ctx, func(db *gorm.DB) error {
			if err := neverUsed(db).Where(`realm = ? AND created_at < ?
			AND NOT EXISTS (SELECT 1 FROM email_tokens e WHERE e.user_id = users.id AND e.expires_at > ? AND e.used_at IS NULL
				AND (e.kind = 'invite' OR (e.created_at > ? AND users.created_at > ?)))`,
				s.realm, before, t, t-3600, before-30*86400).Delete(&User{}).Error; err != nil {
				return err
			}
			// What belonged to them goes too (the email links, a password set by an invite).
			return deleteOrphans(db)
		})
		if err != nil {
			return err
		}
	}
	for _, d := range []struct {
		model any
		where string
		args  []any
	}{
		{&Interaction{}, "expires_at < ?", []any{t}},
		{&AuthCode{}, "expires_at < ?", []any{t - 86400}},
		{&Session{}, "expires_at < ? OR revoked_at < ?", []any{t, t - 86400}},
		{&refreshToken{}, "expires_at < ?", []any{t}},
		{&cimdCache{}, "expires_at < ?", []any{t}},
		{&challenge{}, "expires_at < ?", []any{t}},
		{&LoginCode{}, "expires_at < ? AND link_expires_at < ?", []any{t, t}},
		{&usedJTI{}, "expires_at < ?", []any{t - 60}},
		// Mail no worker sent in time (the mail server was down, or smtp was removed).
		{&mailOutbox{}, "expires_at < ? AND claimed_until <= ?", []any{t, t}},
		// Provider tokens no worker revoked in time (it gives them up itself when it runs).
		{&UpstreamRevocation{}, "expires_at < ? AND claimed_until <= ?", []any{t - 86400, t}},
		{&DeviceCode{}, "expires_at < ?", []any{t - 86400}}, // kept a day, like codes, to spot a replay
		{&CIBARequest{}, "expires_at < ?", []any{t - 86400}},
		{&OrgInvite{}, "expires_at < ?", []any{t}},
		// Logouts and pings that could never be delivered (the worker gives them up itself
		// when it gets to them).
		{&outboxRow{}, "expires_at < ? AND claimed_until < ?", []any{t - 86400, t}},
		{&emailToken{}, "expires_at < ?", []any{t - 86400}},
		{&loginThrottle{}, "locked_until < ? AND updated_at < ?", []any{t, t - 86400}},
		{&loginSource{}, "last_ok_at < ?", []any{t - 7776000}},
		// Registered clients never used within a day (idle ones above).
		{&DCRClient{}, "used_at IS NULL AND created_at < ?", []any{t - 86400}},
		{&auditRow{}, "ts < ?", []any{t - 31536000}}, // a year of audit history
		// The webhook delivery log, a week of it; and deliveries no worker got to in time
		// (webhooks removed from the config, say).
		{&webhookDelivery{}, "created_at < ? AND status <> ?", []any{t - int64(WebhookLogKept.Seconds()), WebhookPending}},
		{&webhookDelivery{}, "expires_at < ? AND claimed_until < ?", []any{t - int64(WebhookLogKept.Seconds()), t}},
		// Apps on devices nobody has used them on for a year.
		{&AppInstance{}, "seen_at < ?", []any{t - 31536000}},
		// Instances that stopped without saying so (killed, or their host gone).
		{&Instance{}, "seen_at < ?", []any{t - InstanceForgottenAfter}},
	} {
		if err := db.Where(d.where, d.args...).Delete(d.model).Error; err != nil {
			return err
		}
	}
	// Clients of sessions that ended without a logout (they expired).
	return db.Where("NOT EXISTS (SELECT 1 FROM sessions x WHERE x.id_hash = rp_sessions.session_hash AND x.revoked_at IS NULL AND x.expires_at > ?)", t).Delete(&rpSession{}).Error
}

// Counts are what the admin console's dashboard shows about the realm.
type Counts struct {
	Users         int64 `json:"users"`
	DisabledUsers int64 `json:"disabled_users"`
	Sessions      int64 `json:"active_sessions"`
	Grants        int64 `json:"active_grants"`
	Groups        int64 `json:"groups"`
	Organizations int64 `json:"organizations"`
}

// Count counts the realm's users, live sessions and grants, groups and organizations.
func (s *Store) Count(ctx context.Context) (Counts, error) {
	var c Counts
	t := now()
	for _, q := range []struct {
		n     *int64
		model any
		where string
		args  []any
	}{
		{&c.Users, &User{}, "realm = ?", []any{s.realm}},
		{&c.DisabledUsers, &User{}, "realm = ? AND disabled", []any{s.realm}},
		{&c.Sessions, &Session{}, "realm = ? AND revoked_at IS NULL AND expires_at > ?", []any{s.realm, t}},
		{&c.Grants, &Grant{}, "realm = ? AND revoked_at IS NULL AND absolute_expires_at > ?", []any{s.realm, t}},
		{&c.Groups, &Group{}, "realm = ?", []any{s.realm}},
		{&c.Organizations, &Organization{}, "realm = ?", []any{s.realm}},
	} {
		if err := s.q(ctx).Model(q.model).Where(q.where, q.args...).Count(q.n).Error; err != nil {
			return c, err
		}
	}
	return c, nil
}
