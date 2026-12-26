package server

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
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
	AuthTime      int64    `json:"auth_time,omitempty"` // a user's tokens only
	ACR           string   `json:"acr,omitempty"`       // the level the sign-in reached (acr.levels)
	AMR           []string `json:"amr,omitempty"`       // RFC 8176 methods of the grant's sign-in, kept on refresh
	GrantID       string   `json:"grant_id,omitempty"`  // a user's tokens only
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified,omitempty"`
	Roles         []string `json:"roles,omitempty"`
	// ResourceAccess holds the roles of the token's audience (a resource, or the client).
	ResourceAccess resourceAccess `json:"resource_access,omitempty"`
	Groups         []string       `json:"groups,omitempty"`
	// The organization the sign-in is for.
	OrgID    string   `json:"org_id,omitempty"`
	OrgSlug  string   `json:"org_slug,omitempty"`
	OrgName  string   `json:"org_name,omitempty"`
	OrgRoles []string `json:"org_roles,omitempty"`
	Cnf      *cnf     `json:"cnf,omitempty"`
	Act      *actor   `json:"act,omitempty"` // token exchange: who acts for the subject
	// Extra are claims claim mappers add (signed with the rest; not read back).
	Extra extraClaims `json:"-"`
}

func (c AccessClaims) MarshalJSON() ([]byte, error) {
	type plain AccessClaims
	b, err := json.Marshal(plain(c))
	return withExtra(b, err, c.Extra)
}

// actor is the act claim of RFC 8693 §4.1: the party acting for the token's subject, and
// in its own act, the one that acted before it.
type actor struct {
	Subject string `json:"sub"`
	Act     *actor `json:"act,omitempty"`
}

func (a *actor) depth() int {
	n := 0
	for ; a != nil; a = a.Act {
		n++
	}
	return n
}

// cnf binds a token to the client's TLS certificate (RFC 8705 §3.1), its DPoP key (RFC
// 9449 §6), or both.
type cnf struct {
	X5tS256 string `json:"x5t#S256,omitempty"`
	JKT     string `json:"jkt,omitempty"`
}

// dpopJKT is the DPoP key a token is bound to, or "".
func (c *cnf) dpopJKT() string {
	if c == nil {
		return ""
	}
	return c.JKT
}

// tokenType is the token_type of an access token with this binding.
func tokenType(c *cnf) string {
	if c.dpopJKT() != "" {
		return "DPoP"
	}
	return "Bearer"
}

// isClientToken: a client credentials token has no user (and no grant).
func (c *AccessClaims) isClientToken() bool { return c.GrantID == "" }

type idClaims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      string   `json:"aud"`
	AuthorizedBy  string   `json:"azp"`
	IssuedAt      int64    `json:"iat"`
	Expiry        int64    `json:"exp"`
	AuthTime      int64    `json:"auth_time"`
	ACR           string   `json:"acr,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
	SessionID     string   `json:"sid,omitempty"`
	AMR           []string `json:"amr,omitempty"`
	AccessHash    string   `json:"at_hash,omitempty"`
	Email         string   `json:"email,omitempty"`
	EmailVerified *bool    `json:"email_verified,omitempty"`
	Name          string   `json:"name,omitempty"`
	Picture       string   `json:"picture,omitempty"`
	Locale        string   `json:"locale,omitempty"`
	Roles         []string `json:"roles,omitempty"`
	// The authorization claims, as in access tokens (the client's own roles).
	ResourceAccess resourceAccess `json:"resource_access,omitempty"`
	Groups         []string       `json:"groups,omitempty"`
	OrgID          string         `json:"org_id,omitempty"`
	OrgSlug        string         `json:"org_slug,omitempty"`
	OrgName        string         `json:"org_name,omitempty"`
	OrgRoles       []string       `json:"org_roles,omitempty"`
	// Act names the console user acting for the subject (an impersonation).
	Act   *actor      `json:"act,omitempty"`
	Extra extraClaims `json:"-"`
}

func (c idClaims) MarshalJSON() ([]byte, error) {
	type plain idClaims
	b, err := json.Marshal(plain(c))
	return withExtra(b, err, c.Extra)
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	// IssuedTokenType is for token exchange responses (RFC 8693 §2.2.1).
	IssuedTokenType string `json:"issued_token_type,omitempty"`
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
	cl, ok := s.authenticateClient(w, r, form, s.cfg().URL("/token"))
	if !ok {
		return
	}
	gt := form.Get("grant_type")
	switch gt {
	case config.GrantAuthCode, config.GrantRefresh, config.GrantClientCreds, config.GrantTokenExchange, config.GrantDeviceCode, config.GrantCIBA:
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "")
		return
	}
	if !cl.allowsGrant(gt) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the client may not use this grant type")
		return
	}
	if s.metrics != nil {
		rec := &statusRecorder{ResponseWriter: w}
		w = rec
		defer func() {
			result := "issued"
			if rec.code() != http.StatusOK {
				result = "error"
			}
			s.metrics.Token(s.Realm(), gt, s.clientLabel(cl.ID), result)
		}()
	}
	// Certificate-bound access tokens (RFC 8705 §3): every token request carries the
	// certificate the tokens are bound to.
	var bind *cnf
	if cl.BoundTokens {
		cert := s.clientCert(r)
		if cert == nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "a client certificate is required")
			return
		}
		bind = &cnf{X5tS256: certThumbprint(cert)}
	}
	// DPoP-bound access tokens (RFC 9449 §5): a request with a proof gets tokens bound to
	// its key, and a client registered for DPoP must send one.
	proof, derr := s.checkDPoP(r, "/token", "")
	if derr != nil {
		s.writeDPoPError(w, derr)
		return
	}
	if proof == nil && cl.DPoPBound {
		s.writeDPoPError(w, &dpopError{"invalid_dpop_proof", "this client must send a DPoP proof"})
		return
	}
	if proof != nil {
		if bind == nil {
			bind = &cnf{}
		}
		bind.JKT = proof.JKT
		s.setDPoPNonce(w)
	}
	switch gt {
	case config.GrantAuthCode:
		s.tokenFromCode(w, r, form, cl, bind)
	case config.GrantRefresh:
		s.tokenFromRefresh(w, r, form, cl, bind)
	case config.GrantClientCreds:
		s.tokenFromClientCredentials(w, r, form, cl, bind)
	case config.GrantTokenExchange:
		s.tokenFromExchange(w, r, form, cl, bind)
	case config.GrantDeviceCode:
		s.tokenFromDeviceCode(w, r, form, cl, bind)
	case config.GrantCIBA:
		s.tokenFromCIBA(w, r, form, cl, bind)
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
	res := s.cfg().Resource(vals[0])
	return res != nil && res.URL == granted
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Server) tokenFromCode(w http.ResponseWriter, r *http.Request, form url.Values, cl *client, bind *cnf) {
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
			s.deliveries.poke()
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
	if code.CodeChallenge == "" {
		// Only a pkce: optional client gets a code without a challenge. A verifier for it
		// is refused (RFC 9700 §2.1.1: a PKCE downgrade), as is the code once the client
		// no longer allows it.
		if _, sent := form["code_verifier"]; sent || !cl.pkceOptional() {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
	} else if len(verifier) < 43 || len(verifier) > 128 || subtle.ConstantTimeCompare([]byte(pkceS256(verifier)), []byte(code.CodeChallenge)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	if !s.requestedResource(form, code.Resource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource does not match the authorization grant")
		return
	}
	// A code bound with dpop_jkt is redeemed only with a proof from that key (RFC 9449 §10).
	if code.DPoPJKT != "" && subtle.ConstantTimeCompare([]byte(code.DPoPJKT), []byte(bind.dpopJKT())) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the authorization code is bound to another DPoP key")
		return
	}
	attestation, aerr := s.checkGrantAttestation(r, cl, code.Attested, bind)
	if aerr != nil {
		aerr.write(w)
		return
	}
	user, err := s.store.User(ctx, code.UserID)
	if err != nil || user.Disabled {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user is not active")
		return
	}
	// A code is only as good as the sign-in it came from: once that session ends (signed
	// out, or revoked by a password reset or change), its codes are worthless too.
	var codeSess *store.Session
	if code.SessionHash != "" {
		if codeSess, err = s.store.SessionByHash(ctx, code.SessionHash); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the sign-in this code came from has ended")
			return
		}
	}
	grant, refresh, err := s.store.RedeemCode(ctx, code, refreshBinding(cl, bind), s.cfg().Tokens.RefreshAbsolute.D(), s.cfg().Tokens.RefreshSliding.D())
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
	s.audit(r, store.AuditEvent{Event: "grant_created", ClientID: cl.ID, UserID: user.ID, Resource: grant.Resource, GrantID: grant.ID, Detail: attestation})
	if slices.Contains(grant.Scopes, "openid") {
		// The ID token names the session (sid): the client hears when it ends.
		s.recordRPSession(ctx, cl, code.SessionHash, user.ID)
	}
	if !cl.allowsGrant(config.GrantRefresh) {
		refresh = "" // (the stored one is useless to a client without the refresh_token grant)
	}
	if codeSess != nil && codeSess.ImpersonatorID != "" {
		// An impersonation's tokens say who acts for the user (RFC 8693 §4.1), last no
		// longer than it does, and can't be refreshed after it.
		act := &actor{Subject: codeSess.ImpersonatorID}
		s.audit(r, store.AuditEvent{Event: "impersonation_token_issued", ClientID: cl.ID, UserID: user.ID, GrantID: grant.ID,
			Detail: map[string]any{"by": "admin:" + codeSess.ImpersonatorID, "admin_id": codeSess.ImpersonatorID, "session": store.SID(codeSess.IDHash)}})
		s.respondTokensAs(w, cl, user, grant, grant.Scopes, "", code.Nonce, code.SessionHash, code.AMR, bind, act, codeSess.ExpiresAt)
		return
	}
	s.respondTokens(w, cl, user, grant, grant.Scopes, refresh, code.Nonce, code.SessionHash, code.AMR, bind)
}

func (s *Server) tokenFromRefresh(w http.ResponseWriter, r *http.Request, form url.Values, cl *client, bind *cnf) {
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
		s.deliveries.poke()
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
	// A public client's refresh tokens are bound to the DPoP key it first used (RFC 9449 §5).
	if g.DPoPJKT != "" && subtle.ConstantTimeCompare([]byte(g.DPoPJKT), []byte(bind.dpopJKT())) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is bound to another DPoP key")
		return
	}
	attestation, aerr := s.checkGrantAttestation(r, cl, g.Attested, bind)
	if aerr != nil {
		aerr.write(w)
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
	if err != nil || !s.mayUse(cl, s.cfg().Resource(g.Resource), user) || (g.Resource != "" && s.cfg().Resource(g.Resource) == nil) {
		s.store.RevokeGrant(ctx, g.ID, "", "policy")
		s.deliveries.poke()
		s.audit(r, store.AuditEvent{Event: "refresh_denied", ClientID: cl.ID, UserID: g.UserID, GrantID: g.ID})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "access is no longer allowed")
		return
	}
	// A grant for an organization lasts while the user is a member.
	if g.OrgID != "" && s.orgFor(ctx, g.OrgID, user.ID) == nil {
		s.store.RevokeGrant(ctx, g.ID, "", "policy")
		s.deliveries.poke()
		s.audit(r, store.AuditEvent{Event: "refresh_denied", ClientID: cl.ID, UserID: g.UserID, GrantID: g.ID, Detail: map[string]any{"reason": "organization"}})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "access is no longer allowed")
		return
	}
	next, err := s.store.RotateRefresh(ctx, token, g, s.cfg().Tokens.RefreshSliding.D())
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
	s.audit(r, store.AuditEvent{Event: "token_refreshed", ClientID: cl.ID, UserID: user.ID, Resource: g.Resource, GrantID: g.ID, Detail: attestation})
	s.respondTokens(w, cl, user, g, scopes, next, "", "", g.AMR, bind) // the amr of the grant's sign-in
}

// refreshBinding is the DPoP key a new grant's refresh tokens are bound to: a public
// client's proof key. A confidential client's refresh tokens are already bound to it by
// client authentication, so they are not bound to a key (RFC 9449 §5), and it may change keys.
// One that signs people in on its own screens is an app on their devices, where a secret is
// none: its refresh tokens are bound all the same.
func refreshBinding(cl *client, bind *cnf) string {
	if cl.public || cl.InApp {
		return bind.dpopJKT()
	}
	return ""
}

func (s *Server) respondTokens(w http.ResponseWriter, cl *client, u *store.User, g *store.Grant, scopes []string, refresh, nonce, sessionHash, amr string, bind *cnf) {
	s.respondTokensAs(w, cl, u, g, scopes, refresh, nonce, sessionHash, amr, bind, nil, 0)
}

// respondTokensAs issues tokens with an act claim (act; nil for none) that expire by
// until (unix time; 0 for no limit beyond their own).
func (s *Server) respondTokensAs(w http.ResponseWriter, cl *client, u *store.User, g *store.Grant, scopes []string, refresh, nonce, sessionHash, amr string, bind *cnf, act *actor, until int64) {
	now := time.Now().Unix()
	ttl := int64(s.cfg().Tokens.AccessTTL.D().Seconds())
	idTTL := int64(s.cfg().Tokens.IDTokenTTL.D().Seconds())
	if until > 0 {
		ttl, idTTL = max(1, min(ttl, until-now)), max(1, min(idTTL, until-now))
	}
	aud := g.Resource
	if aud == "" {
		aud = cl.ID
	}
	ctx := context.Background()
	p := s.principalOf(ctx, u)
	res := s.cfg().Resource(g.Resource)
	at := AccessClaims{
		Issuer: s.cfg().Issuer, Subject: u.ID, Audience: aud, ClientID: cl.ID, Scope: strings.Join(scopes, " "),
		IssuedAt: now, NotBefore: now, Expiry: now + ttl, JTI: store.NewID(), AuthTime: g.AuthTime, GrantID: g.ID,
		ACR: s.acrOf(g.AMR), AMR: strings.Fields(g.AMR), Cnf: bind, Act: act,
	}
	s.fillAccess(ctx, &at, p, cl, res, scopes, g.OrgID)
	// The email goes to the client and resource only when the email scope was granted
	// (and shown on the consent screen).
	if u.EmailVerified && slices.Contains(scopes, "email") {
		at.Email, at.EmailVerified = u.Email, true
	}
	accessAlg := cl.SigningAlg
	if res != nil {
		accessAlg = res.SigningAlg
	}
	access, err := s.keys.Sign(keys.TypAccess, at, accessAlg)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	resp := tokenResponse{AccessToken: access, TokenType: tokenType(bind), ExpiresIn: ttl, RefreshToken: refresh, Scope: strings.Join(scopes, " ")}
	if slices.Contains(scopes, "openid") {
		idAlg := cl.SigningAlg
		if idAlg == "" {
			idAlg = string(s.keys.Default())
		}
		idc := idClaims{
			Issuer: s.cfg().Issuer, Subject: u.ID, Audience: cl.ID, AuthorizedBy: cl.ID, IssuedAt: now,
			Expiry: now + idTTL, AuthTime: g.AuthTime, Nonce: nonce,
			ACR: at.ACR, AccessHash: halfHash(idAlg, access), Act: act,
		}
		if sessionHash != "" {
			idc.SessionID = store.SID(sessionHash)
		}
		idc.AMR = strings.Fields(amr)
		s.profileClaims(ctx, &idc, p, cl, scopes, g.OrgID, config.TokenID)
		if resp.IDToken, err = s.keys.Sign(keys.TypID, idc, idAlg); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
			return
		}
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, resp)
}

// profileClaims adds the claims the scopes ask for to an ID token or user info response
// (kind): the profile, the roles (the realm's and the client's own), groups, the
// organization and mapped claims.
func (s *Server) profileClaims(ctx context.Context, c *idClaims, p *principal, cl *client, scopes []string, orgID, kind string) {
	u := p.user
	if slices.Contains(scopes, "email") && u.Email != "" {
		v := u.EmailVerified
		c.Email, c.EmailVerified = u.Email, &v
	}
	if slices.Contains(scopes, "profile") {
		c.Name, c.Picture, c.Locale = u.Name, u.Picture, u.Locale
	}
	if slices.Contains(scopes, "roles") {
		c.Roles = s.realmRoles(p)
		c.ResourceAccess = newResourceAccess(s.audienceRoles(p, cl, nil))
	}
	if f := cl.groupsFormat(); f != "" && slices.Contains(scopes, "groups") {
		c.Groups = groupsClaim(p, f)
	}
	if o := s.orgFor(ctx, orgID, u.ID); o != nil {
		c.OrgID, c.OrgSlug, c.OrgName, c.OrgRoles = o.ID, o.Slug, o.Name, o.Roles
	}
	c.Extra = s.mappedClaims(ctx, p, cl.mappers(), scopes, kind)
}

// certBindingHolds: a token bound to a certificate is only good with that certificate.
func (s *Server) certBindingHolds(r *http.Request, c *AccessClaims) bool {
	if c.Cnf == nil || c.Cnf.X5tS256 == "" {
		return true
	}
	cert := s.clientCert(r)
	return cert != nil && subtle.ConstantTimeCompare([]byte(certThumbprint(cert)), []byte(c.Cnf.X5tS256)) == 1
}

// verifyAccess validates one of our access tokens (for userinfo and revocation).
func (s *Server) verifyAccess(token string) (*AccessClaims, error) {
	var c AccessClaims
	if err := s.keys.Verify(token, keys.TypAccess, &c); err != nil {
		return nil, err
	}
	if c.Issuer != s.cfg().Issuer || c.Expiry < time.Now().Unix() {
		return nil, errors.New("invalid token")
	}
	return &c, nil
}

func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// Bearer tokens (RFC 6750), and DPoP-bound ones with a proof (RFC 9449 §7).
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	isDPoP := strings.EqualFold(scheme, "DPoP")
	deny := func(code string) {
		if isDPoP {
			w.Header().Set("WWW-Authenticate", dpopChallenge(code))
		} else {
			w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
		}
		writeOAuthError(w, http.StatusUnauthorized, code, "")
	}
	if (!isDPoP && !strings.EqualFold(scheme, "Bearer")) || token == "" || strings.ContainsAny(token, " \t") {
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
	if c.isClientToken() || !s.certBindingHolds(r, c) {
		deny("invalid_token")
		return
	}
	// A DPoP-bound token comes with the DPoP scheme and a proof of its key; an unbound one
	// with Bearer.
	if jkt := c.Cnf.dpopJKT(); jkt != "" || isDPoP {
		if !isDPoP || jkt == "" {
			isDPoP = true
			deny("invalid_token")
			return
		}
		proof, derr := s.checkDPoP(r, "/userinfo", token)
		if derr == nil && proof == nil {
			derr = &dpopError{"invalid_dpop_proof", ""}
		}
		if derr == nil && subtle.ConstantTimeCompare([]byte(proof.JKT), []byte(jkt)) != 1 {
			derr = &dpopError{"invalid_dpop_proof", ""}
		}
		if derr != nil {
			if derr.code == "server_error" {
				writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
				return
			}
			s.setDPoPNonce(w)
			deny(derr.code)
			return
		}
		s.setDPoPNonce(w)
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
	cl, err := s.resolveClient(r.Context(), c.ClientID)
	if err != nil {
		deny("invalid_token")
		return
	}
	var out idClaims
	s.profileClaims(r.Context(), &out, s.principalOf(r.Context(), u), cl, scopes, g.OrgID, config.TokenUserinfo)
	writeJSON(w, http.StatusOK, userinfo{
		Subject: u.ID, Email: out.Email, EmailVerified: out.EmailVerified, Name: out.Name, Picture: out.Picture, Locale: out.Locale, Roles: out.Roles,
		ResourceAccess: out.ResourceAccess, Groups: out.Groups, OrgID: out.OrgID, OrgSlug: out.OrgSlug, OrgName: out.OrgName, OrgRoles: out.OrgRoles,
		Extra: out.Extra,
	})
}

// userinfo is the UserInfo response (OpenID Connect Core §5.3.2). Every standard member is
// always present: those the scopes don't cover as empty strings or null.
type userinfo struct {
	Subject        string         `json:"sub"`
	Email          string         `json:"email"`
	EmailVerified  *bool          `json:"email_verified"`
	Name           string         `json:"name"`
	Picture        string         `json:"picture"`
	Locale         string         `json:"locale"`
	Roles          []string       `json:"roles"`
	ResourceAccess resourceAccess `json:"resource_access,omitempty"`
	Groups         []string       `json:"groups,omitempty"`
	OrgID          string         `json:"org_id,omitempty"`
	OrgSlug        string         `json:"org_slug,omitempty"`
	OrgName        string         `json:"org_name,omitempty"`
	OrgRoles       []string       `json:"org_roles,omitempty"`
	Extra          extraClaims    `json:"-"`
}

func (u userinfo) MarshalJSON() ([]byte, error) {
	type plain userinfo
	b, err := json.Marshal(plain(u))
	return withExtra(b, err, u.Extra)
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
	cl, ok := s.authenticateClient(w, r, form, s.cfg().URL("/revoke"))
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
		if c.isClientToken() || s.exchanged(r.Context(), c) {
			// No grant of this client's to revoke: the token itself is remembered as revoked
			// until it expires, which introspection reports.
			if fresh, err := s.store.UseJTI(r.Context(), store.JTIRevoked, cl.ID, c.JTI, c.Expiry); err == nil && fresh {
				s.audit(r, store.AuditEvent{Event: "token_revoked", ClientID: cl.ID, Resource: c.Audience, Detail: map[string]any{"by": "client"}})
			}
		} else {
			grantID, userID = c.GrantID, c.Subject
		}
	}
	if grantID != "" {
		if changed, _ := s.store.RevokeGrant(r.Context(), grantID, "", store.RevokedByClient); changed {
			s.audit(r, store.AuditEvent{Event: "grant_revoked", ClientID: cl.ID, UserID: userID, GrantID: grantID, Detail: map[string]any{"by": "client"}})
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// exchanged reports a token from a token exchange: its grant is another client's. Revoking
// it revokes the token alone, not the user's grant with that client.
func (s *Server) exchanged(ctx context.Context, c *AccessClaims) bool {
	g, err := s.store.Grant(ctx, c.GrantID)
	return err == nil && g.ClientID != c.ClientID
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
