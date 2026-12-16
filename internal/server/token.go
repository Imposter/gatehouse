package server

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// AccessClaims are the claims of a Gatehouse access token (RFC 9068 profile).
type AccessClaims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      string   `json:"aud"`
	ClientID      string   `json:"client_id"`
	Scope         string   `json:"scope"`
	IssuedAt      int64    `json:"iat"`
	NotBefore     int64    `json:"nbf"`
	Expiry        int64    `json:"exp"`
	JTI           string   `json:"jti"`
	AuthTime      int64    `json:"auth_time"`
	GrantID       string   `json:"grant_id"`
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified,omitempty"`
	Roles         []string `json:"roles,omitempty"`
}

type idClaims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      string   `json:"aud"`
	AuthorizedBy  string   `json:"azp"`
	IssuedAt      int64    `json:"iat"`
	Expiry        int64    `json:"exp"`
	AuthTime      int64    `json:"auth_time"`
	Nonce         string   `json:"nonce,omitempty"`
	SessionID     string   `json:"sid,omitempty"`
	AMR           []string `json:"amr,omitempty"`
	AccessHash    string   `json:"at_hash,omitempty"`
	Email         string   `json:"email,omitempty"`
	EmailVerified *bool    `json:"email_verified,omitempty"`
	Name          string   `json:"name,omitempty"`
	Picture       string   `json:"picture,omitempty"`
	Roles         []string `json:"roles,omitempty"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// authenticateClient implements client_secret_basic, client_secret_post and none (public
// clients). The second result is false when it already wrote an error.
func (s *Server) authenticateClient(w http.ResponseWriter, r *http.Request, form url.Values) (*client, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		var err1, err2 error
		id, err1 = url.QueryUnescape(id)
		secret, err2 = url.QueryUnescape(secret)
		if err1 != nil || err2 != nil {
			basic = false
		}
		if fid := form.Get("client_id"); fid != "" && fid != id {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id mismatch")
			return nil, false
		}
	} else {
		id = form.Get("client_id")
		secret = form.Get("client_secret")
	}
	fail := func() (*client, bool) {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="gatehouse"`)
		}
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return nil, false
	}
	cl, err := s.resolveClient(r.Context(), id)
	if err != nil {
		return fail()
	}
	if cl.public {
		if secret != "" {
			return fail()
		}
		return cl, true
	}
	if !cl.checkSecret(secret) {
		return fail()
	}
	return cl, true
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request")
		return
	}
	for k, v := range form {
		if len(v) > 1 && k != "resource" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "duplicate parameter "+k)
			return
		}
	}
	cl, ok := s.authenticateClient(w, r, form)
	if !ok {
		return
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		s.tokenFromCode(w, r, form, cl)
	case "refresh_token":
		s.tokenFromRefresh(w, r, form, cl)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "")
	}
}

// requestedResource checks the token request's resource parameter against the grant's.
func (s *Server) requestedResource(form url.Values, granted string) bool {
	vals := form["resource"]
	if len(vals) == 0 {
		return true
	}
	if len(vals) > 1 {
		return false
	}
	res := s.cfg.Resource(vals[0])
	return res != nil && res.URL == granted
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Server) tokenFromCode(w http.ResponseWriter, r *http.Request, form url.Values, cl *client) {
	ctx := r.Context()
	code, err := s.store.Code(ctx, form.Get("code"))
	if err != nil || code.ClientID != cl.ID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
		return
	}
	if code.UsedAt != nil {
		// OAuth 2.1 §4.1.3: a replayed code revokes what was issued from it.
		if code.GrantID != "" {
			s.store.RevokeGrant(ctx, code.GrantID, "", "code_reuse")
		}
		s.audit(r, store.AuditEvent{Event: "code_reuse_detected", ClientID: cl.ID, UserID: code.UserID, GrantID: code.GrantID})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
		return
	}
	if code.ExpiresAt < time.Now().Unix() {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code expired")
		return
	}
	if form.Get("redirect_uri") != code.RedirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match the authorization request")
		return
	}
	verifier := form.Get("code_verifier")
	if len(verifier) < 43 || len(verifier) > 128 || subtle.ConstantTimeCompare([]byte(pkceS256(verifier)), []byte(code.CodeChallenge)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	if !s.requestedResource(form, code.Resource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource does not match the authorization grant")
		return
	}
	user, err := s.store.User(ctx, code.UserID)
	if err != nil || user.Disabled {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user is not active")
		return
	}
	// A code is only as good as the sign-in it came from: once that session ends (signed
	// out, or revoked by a password reset or change), its codes are worthless too.
	if code.SessionHash != "" {
		if _, err := s.store.SessionByHash(ctx, code.SessionHash); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the sign-in this code came from has ended")
			return
		}
	}
	grant, refresh, err := s.store.RedeemCode(ctx, code, s.cfg.Tokens.RefreshAbsolute.D(), s.cfg.Tokens.RefreshSliding.D())
	if errors.Is(err, store.ErrNotFound) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid authorization code")
		return
	}
	if err != nil {
		s.log.Error("redeem code", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if cl.Kind == kindDCR {
		s.store.DCRClientUsed(ctx, cl.ID) // used clients are kept; unused ones are pruned
	}
	s.audit(r, store.AuditEvent{Event: "grant_created", ClientID: cl.ID, UserID: user.ID, Resource: grant.Resource, GrantID: grant.ID})
	s.respondTokens(w, cl, user, grant, grant.Scopes, refresh, code.Nonce, code.SessionHash, code.AMR)
}

func (s *Server) tokenFromRefresh(w http.ResponseWriter, r *http.Request, form url.Values, cl *client) {
	ctx := r.Context()
	token := form.Get("refresh_token")
	st, err := s.store.RefreshToken(ctx, token)
	invalid := func() { writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token") }
	if err != nil || st.Grant.ClientID != cl.ID || st.Grant.RevokedAt != nil {
		invalid()
		return
	}
	g := st.Grant
	reuse := func() {
		s.store.RevokeGrant(ctx, g.ID, "", "refresh_reuse")
		s.audit(r, store.AuditEvent{Event: "refresh_reuse_detected", ClientID: cl.ID, UserID: g.UserID, GrantID: g.ID})
		invalid()
	}
	if st.Used {
		reuse()
		return
	}
	if st.ExpiresAt < time.Now().Unix() {
		invalid()
		return
	}
	if !s.requestedResource(form, g.Resource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource does not match the grant")
		return
	}
	scopes := g.Scopes
	if raw := form.Get("scope"); raw != "" {
		scopes = nil
		for _, sc := range strings.Fields(raw) {
			if !slices.Contains(g.Scopes, sc) {
				writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "scope exceeds the grant")
				return
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
	}
	// The user and the policy are checked again on every refresh.
	user, err := s.store.User(ctx, g.UserID)
	if err != nil || !s.mayUse(cl, s.cfg.Resource(g.Resource), user) || (g.Resource != "" && s.cfg.Resource(g.Resource) == nil) {
		s.store.RevokeGrant(ctx, g.ID, "", "policy")
		s.audit(r, store.AuditEvent{Event: "refresh_denied", ClientID: cl.ID, UserID: g.UserID, GrantID: g.ID})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "access is no longer allowed")
		return
	}
	next, err := s.store.RotateRefresh(ctx, token, g, s.cfg.Tokens.RefreshSliding.D())
	if errors.Is(err, store.ErrReused) {
		reuse()
		return
	}
	if err != nil {
		s.log.Error("rotate refresh", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if cl.Kind == kindDCR {
		s.store.DCRClientUsed(ctx, cl.ID) // still in use: not pruned while its grants refresh
	}
	s.audit(r, store.AuditEvent{Event: "token_refreshed", ClientID: cl.ID, UserID: user.ID, Resource: g.Resource, GrantID: g.ID})
	s.respondTokens(w, cl, user, g, scopes, next, "", "", "")
}

func (s *Server) respondTokens(w http.ResponseWriter, cl *client, u *store.User, g *store.Grant, scopes []string, refresh, nonce, sessionHash, amr string) {
	now := time.Now().Unix()
	ttl := int64(s.cfg.Tokens.AccessTTL.D().Seconds())
	aud := g.Resource
	if aud == "" {
		aud = cl.ID
	}
	roles := s.rolesFor(u)
	at := AccessClaims{
		Issuer: s.cfg.Issuer, Subject: u.ID, Audience: aud, ClientID: cl.ID, Scope: strings.Join(scopes, " "),
		IssuedAt: now, NotBefore: now, Expiry: now + ttl, JTI: store.NewID(), AuthTime: g.AuthTime, GrantID: g.ID,
		Roles: roles,
	}
	// The email goes to the client and resource only when the email scope was granted
	// (and shown on the consent screen).
	if u.EmailVerified && slices.Contains(scopes, "email") {
		at.Email, at.EmailVerified = u.Email, true
	}
	accessAlg := cl.SigningAlg
	if res := s.cfg.Resource(g.Resource); res != nil {
		accessAlg = res.SigningAlg
	}
	access, err := s.keys.Sign(keys.TypAccess, at, accessAlg)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	resp := tokenResponse{AccessToken: access, TokenType: "Bearer", ExpiresIn: ttl, RefreshToken: refresh, Scope: strings.Join(scopes, " ")}
	if slices.Contains(scopes, "openid") {
		idAlg := cl.SigningAlg
		if idAlg == "" {
			idAlg = string(s.keys.Default())
		}
		idc := idClaims{
			Issuer: s.cfg.Issuer, Subject: u.ID, Audience: cl.ID, AuthorizedBy: cl.ID, IssuedAt: now,
			Expiry: now + int64(s.cfg.Tokens.IDTokenTTL.D().Seconds()), AuthTime: g.AuthTime, Nonce: nonce,
			AccessHash: halfHash(idAlg, access),
		}
		if sessionHash != "" {
			idc.SessionID = sessionHash[:32]
		}
		idc.AMR = strings.Fields(amr)
		s.profileClaims(&idc, u, scopes, roles)
		if resp.IDToken, err = s.keys.Sign(keys.TypID, idc, idAlg); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
			return
		}
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) profileClaims(c *idClaims, u *store.User, scopes []string, roles []string) {
	if slices.Contains(scopes, "email") && u.Email != "" {
		v := u.EmailVerified
		c.Email, c.EmailVerified = u.Email, &v
	}
	if slices.Contains(scopes, "profile") {
		c.Name, c.Picture = u.Name, u.Picture
	}
	if slices.Contains(scopes, "roles") {
		c.Roles = roles
	}
}

// verifyAccess validates one of our access tokens (for userinfo and revocation).
func (s *Server) verifyAccess(token string) (*AccessClaims, error) {
	var c AccessClaims
	if err := s.keys.Verify(token, keys.TypAccess, &c); err != nil {
		return nil, err
	}
	if c.Issuer != s.cfg.Issuer || c.Expiry < time.Now().Unix() {
		return nil, errors.New("invalid token")
	}
	return &c, nil
}

func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	authz := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(authz, "Bearer ")
	deny := func(code string) {
		w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
		writeOAuthError(w, http.StatusUnauthorized, code, "")
	}
	if !ok || token == "" {
		deny("invalid_request")
		return
	}
	c, err := s.verifyAccess(token)
	// Only a token issued for the client itself: one meant for a resource server could
	// otherwise be replayed here by that server.
	if err != nil || c.Audience != c.ClientID {
		deny("invalid_token")
		return
	}
	g, err := s.store.Grant(r.Context(), c.GrantID)
	if err != nil || g.RevokedAt != nil {
		deny("invalid_token")
		return
	}
	scopes := strings.Fields(c.Scope)
	if !slices.Contains(scopes, "openid") {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "")
		return
	}
	u, err := s.store.User(r.Context(), c.Subject)
	if err != nil || u.Disabled {
		deny("invalid_token")
		return
	}
	var out idClaims
	s.profileClaims(&out, u, scopes, s.rolesFor(u))
	writeJSON(w, http.StatusOK, map[string]any{
		"sub": u.ID, "email": out.Email, "email_verified": out.EmailVerified, "name": out.Name, "picture": out.Picture, "roles": out.Roles,
	})
}

// handleRevoke is RFC 7009. Unknown tokens and other clients' tokens are ignored (200).
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	cl, ok := s.authenticateClient(w, r, form)
	if !ok {
		return
	}
	token := form.Get("token")
	if token == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	var grantID, userID string
	if st, err := s.store.RefreshToken(r.Context(), token); err == nil {
		if st.Grant.ClientID == cl.ID {
			grantID, userID = st.Grant.ID, st.Grant.UserID
		}
	} else if c, err := s.verifyAccess(token); err == nil && c.ClientID == cl.ID {
		grantID, userID = c.GrantID, c.Subject
	}
	if grantID != "" {
		if changed, _ := s.store.RevokeGrant(r.Context(), grantID, "", "revoked_by_client"); changed {
			s.audit(r, store.AuditEvent{Event: "grant_revoked", ClientID: cl.ID, UserID: userID, GrantID: grantID, Detail: map[string]any{"by": "client"}})
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// halfHash is the at_hash / c_hash of OIDC Core: the left half of the token's hash, using
// the hash of the ID token's algorithm (SHA-512 for EdDSA with Ed25519).
func halfHash(alg, token string) string {
	var sum []byte
	switch {
	case strings.HasSuffix(alg, "384"):
		h := sha512.Sum384([]byte(token))
		sum = h[:]
	case strings.HasSuffix(alg, "512"), alg == "EdDSA":
		h := sha512.Sum512([]byte(token))
		sum = h[:]
	default:
		h := sha256.Sum256([]byte(token))
		sum = h[:]
	}
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}
