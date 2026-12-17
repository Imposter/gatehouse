package server

import (
	"context"
	"crypto/subtle"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// tokenFromClientCredentials is the client credentials grant (OAuth 2.1 §4.2): a confidential
// client gets an access token for itself, for one of the resources it lists. There is no
// user, so no refresh token, no ID token, and the subject is the client_id.
func (s *Server) tokenFromClientCredentials(w http.ResponseWriter, r *http.Request, form url.Values, cl *client, bind *cnf) {
	if cl.Kind != kindConfig || cl.public {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the client may not use this grant type")
		return
	}
	var res *config.Resource
	switch vals := form["resource"]; {
	case len(vals) > 1:
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "only one resource per request is supported")
		return
	case len(vals) == 1:
		if res = s.cfg().Resource(vals[0]); res == nil || !slices.Contains(cl.Resources, res.URL) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_target", "unknown resource")
			return
		}
	case len(cl.Resources) == 1:
		res = s.cfg().Resource(cl.Resources[0])
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "the resource parameter (RFC 8707) is required")
		return
	}
	if res == nil { // (a resource removed from the config since the client was read)
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "unknown resource")
		return
	}
	// The client gets the scopes it is configured with, and only those the resource has.
	var allowed []string
	for _, sc := range cl.ExtraScopes {
		if slices.Contains(res.Scopes, sc) {
			allowed = append(allowed, sc)
		}
	}
	scopes := allowed
	if raw := form.Get("scope"); raw != "" {
		scopes = nil
		for _, sc := range strings.Fields(raw) {
			if !slices.Contains(allowed, sc) {
				writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "scope not available: "+sc)
				return
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
	}
	now := time.Now().Unix()
	ttl := int64(s.cfg().Tokens.AccessTTL.D().Seconds())
	at := AccessClaims{
		Issuer: s.cfg().Issuer, Subject: cl.ID, Audience: res.URL, ClientID: cl.ID, Scope: strings.Join(scopes, " "),
		IssuedAt: now, NotBefore: now, Expiry: now + ttl, JTI: store.NewID(), Cnf: bind,
	}
	access, err := s.keys.Sign(keys.TypAccess, at, res.SigningAlg)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.audit(r, store.AuditEvent{Event: "client_token_issued", ClientID: cl.ID, Resource: res.URL, Detail: map[string]any{"scope": at.Scope}})
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, tokenResponse{AccessToken: access, TokenType: tokenType(bind), ExpiresIn: ttl, Scope: at.Scope})
}

// introspector is who asks the introspection endpoint: a confidential client, or a
// resource server with introspection credentials.
type introspector struct {
	client   *client
	resource *config.Resource
}

// handleIntrospect is RFC 7662 token introspection. Callers authenticate: confidential
// clients see their own tokens, resource servers the access tokens issued for them.
// Anything else, invalid or not, is {"active": false}.
func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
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
		if len(v) > 1 {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "duplicate parameter "+k)
			return
		}
	}
	caller, ok := s.authenticateIntrospector(w, r, form)
	if !ok {
		return
	}
	token := form.Get("token")
	if token == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	resp := s.introspect(r.Context(), caller, token)
	if resp == nil {
		resp = inactiveToken{Active: false}
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, resp)
}

// authenticateIntrospector authenticates a resource server by its introspection
// credentials, or else a confidential client.
func (s *Server) authenticateIntrospector(w http.ResponseWriter, r *http.Request, form url.Values) (*introspector, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else if form.Get("client_assertion") == "" {
		id, secret = form.Get("client_id"), form.Get("client_secret")
	}
	if res := s.cfg().IntrospectingResource(id); res != nil {
		if fid := form.Get("client_id"); (basic && fid != "" && fid != id) || (basic && form.Get("client_secret") != "") || !res.Introspection.Check(secret) {
			if basic {
				w.Header().Set("WWW-Authenticate", `Basic realm="gatehouse"`)
			}
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return nil, false
		}
		return &introspector{resource: res}, true
	}
	cl, ok := s.authenticateClient(w, r, form, s.cfg().URL("/introspect"))
	if !ok {
		return nil, false
	}
	if cl.public {
		// Anyone can be a public client: introspection is for those who can prove who they are.
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "introspection needs client authentication")
		return nil, false
	}
	return &introspector{client: cl}, true
}

// Introspection responses (RFC 7662 §2.2): for an access token, a refresh token, and any
// token that is not active or that the caller may not see.
type accessIntrospection struct {
	Active    bool   `json:"active"`
	TokenType string `json:"token_type"`
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	Expiry    int64  `json:"exp"`
	JTI       string `json:"jti"`
	// A user's token: its grant and sign-in time.
	GrantID  string `json:"grant_id,omitempty"`
	AuthTime int64  `json:"auth_time,omitempty"`
	// Set together, when the token carries an email address.
	Email         string   `json:"email,omitempty"`
	EmailVerified *bool    `json:"email_verified,omitempty"`
	Roles         []string `json:"roles,omitempty"`
	// The authorization claims the token carries (not the mapped ones: read the token).
	ResourceAccess resourceAccess `json:"resource_access,omitempty"`
	Groups         []string       `json:"groups,omitempty"`
	OrgID          string         `json:"org_id,omitempty"`
	OrgSlug        string         `json:"org_slug,omitempty"`
	OrgName        string         `json:"org_name,omitempty"`
	OrgRoles       []string       `json:"org_roles,omitempty"`
	Cnf            *cnf           `json:"cnf,omitempty"`
	Act            *actor         `json:"act,omitempty"`
}

type refreshIntrospection struct {
	Active   bool   `json:"active"`
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud,omitempty"` // the grant's resource, if it has one
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	Expiry   int64  `json:"exp"`
	AuthTime int64  `json:"auth_time"`
	GrantID  string `json:"grant_id"`
}

type inactiveToken struct {
	Active bool `json:"active"`
}

// introspect returns the introspection response for an active token the caller may see, or
// nil.
func (s *Server) introspect(ctx context.Context, caller *introspector, token string) any {
	if st, err := s.store.RefreshToken(ctx, token); err == nil {
		return s.introspectRefresh(ctx, caller, st)
	}
	c, err := s.verifyAccess(token)
	if err != nil {
		return nil
	}
	switch {
	case caller.resource != nil && c.Audience == caller.resource.URL:
	case caller.client != nil && c.ClientID == caller.client.ID:
	default:
		return nil
	}
	if !s.accessActive(ctx, c) {
		return nil
	}
	out := accessIntrospection{
		Active: true, TokenType: tokenType(c.Cnf), Issuer: c.Issuer, Subject: c.Subject, Audience: c.Audience,
		ClientID: c.ClientID, Scope: c.Scope, IssuedAt: c.IssuedAt, NotBefore: c.NotBefore, Expiry: c.Expiry, JTI: c.JTI,
		GrantID: c.GrantID, AuthTime: c.AuthTime, Roles: c.Roles, Cnf: c.Cnf, Act: c.Act,
		ResourceAccess: c.ResourceAccess, Groups: c.Groups, OrgID: c.OrgID, OrgSlug: c.OrgSlug, OrgName: c.OrgName, OrgRoles: c.OrgRoles,
	}
	if c.Email != "" {
		out.Email, out.EmailVerified = c.Email, &c.EmailVerified
	}
	return out
}

// accessActive reports whether one of our access tokens (already verified) is still good:
// its resource still configured, and its grant live and user enabled, or for a client's own
// token, the client still allowed the grant and the token not revoked. A token from a token
// exchange (its grant is another client's) also needs its client still allowed to exchange
// tokens, and not to have revoked it.
func (s *Server) accessActive(ctx context.Context, c *AccessClaims) bool {
	if c.NotBefore > time.Now().Unix()+30 {
		return false
	}
	if c.Audience != c.ClientID && s.cfg().Resource(c.Audience) == nil {
		return false // a resource no longer configured
	}
	if c.isClientToken() {
		if c.Subject != c.ClientID {
			return false
		}
		if revoked, err := s.store.JTIRecorded(ctx, store.JTIRevoked, c.ClientID, c.JTI); err != nil || revoked {
			return false
		}
		cl, err := s.resolveClient(ctx, c.ClientID)
		return err == nil && cl.allowsGrant(config.GrantClientCreds)
	}
	g, err := s.store.Grant(ctx, c.GrantID)
	if err != nil || g.RevokedAt != nil || g.UserID != c.Subject {
		return false
	}
	if u, err := s.store.User(ctx, c.Subject); err != nil || u.Disabled {
		return false
	}
	if g.ClientID != c.ClientID {
		if revoked, err := s.store.JTIRecorded(ctx, store.JTIRevoked, c.ClientID, c.JTI); err != nil || revoked {
			return false
		}
		cl, err := s.resolveClient(ctx, c.ClientID)
		if err != nil || !cl.allowsGrant(config.GrantTokenExchange) || cl.Exchange == nil {
			return false
		}
	}
	return true
}

// introspectRefresh: a refresh token is visible to the client it was issued to only.
func (s *Server) introspectRefresh(ctx context.Context, caller *introspector, st *store.RefreshState) any {
	g := st.Grant
	if caller.client == nil || subtle.ConstantTimeCompare([]byte(g.ClientID), []byte(caller.client.ID)) != 1 {
		return nil
	}
	if st.Used || g.RevokedAt != nil || st.ExpiresAt < time.Now().Unix() {
		return nil
	}
	u, err := s.store.User(ctx, g.UserID)
	if err != nil || !s.mayUse(caller.client, s.cfg().Resource(g.Resource), u) || (g.Resource != "" && s.cfg().Resource(g.Resource) == nil) {
		return nil
	}
	return refreshIntrospection{
		Active: true, Issuer: s.cfg().Issuer, Subject: g.UserID, Audience: g.Resource, ClientID: g.ClientID,
		Scope: strings.Join(g.Scopes, " "), Expiry: st.ExpiresAt, AuthTime: g.AuthTime, GrantID: g.ID,
	}
}
