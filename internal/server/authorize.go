package server

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

var standardScopes = []string{"openid", "profile", "email", "roles", "offline_access"}

var pkceChallenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	authMethods := []string{config.AuthNone, config.AuthSecretBasic, config.AuthSecretPost, config.AuthPrivateKeyJWT}
	if s.cfg.MTLS.Enabled() {
		if s.cfg.MTLS.Roots() != nil {
			authMethods = append(authMethods, config.AuthTLS)
		}
		authMethods = append(authMethods, config.AuthSelfSignedTLS)
	}
	assertionAlgs := keys.AssertionAlgorithms()
	doc := map[string]any{
		"issuer":                                                   s.cfg.Issuer,
		"authorization_endpoint":                                   s.cfg.URL("/authorize"),
		"token_endpoint":                                           s.cfg.URL("/token"),
		"userinfo_endpoint":                                        s.cfg.URL("/userinfo"),
		"jwks_uri":                                                 s.cfg.URL("/jwks.json"),
		"revocation_endpoint":                                      s.cfg.URL("/revoke"),
		"end_session_endpoint":                                     s.cfg.URL("/logout"),
		"scopes_supported":                                         s.cfg.AllScopes(),
		"response_types_supported":                                 []string{"code"},
		"response_modes_supported":                                 []string{"query"},
		"grant_types_supported":                                    []string{config.GrantAuthCode, config.GrantRefresh, config.GrantClientCreds, config.GrantTokenExchange, config.GrantDeviceCode},
		"device_authorization_endpoint":                            s.cfg.URL("/device_authorization"),
		"subject_types_supported":                                  []string{"public"},
		"id_token_signing_alg_values_supported":                    s.keys.Algorithms(),
		"token_endpoint_auth_methods_supported":                    authMethods,
		"revocation_endpoint_auth_methods_supported":               authMethods,
		"introspection_endpoint":                                   s.cfg.URL("/introspect"),
		"introspection_endpoint_auth_methods_supported":            authMethods[1:], // not none
		"token_endpoint_auth_signing_alg_values_supported":         assertionAlgs,
		"revocation_endpoint_auth_signing_alg_values_supported":    assertionAlgs,
		"introspection_endpoint_auth_signing_alg_values_supported": assertionAlgs,
		"code_challenge_methods_supported":                         []string{"S256"},
		"prompt_values_supported":                                  []string{"none", "login", "consent"},
		"claims_supported":                                         []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "email", "email_verified", "name", "picture", "roles"},
		"claims_parameter_supported":                               false,
		"request_parameter_supported":                              false,
		"request_uri_parameter_supported":                          false,
		"client_id_metadata_document_supported":                    *s.cfg.CIMD.Enabled,
		"authorization_response_iss_parameter_supported":           true,
	}
	if s.cfg.DCR.Enabled {
		doc["registration_endpoint"] = s.cfg.URL("/register")
	}
	if s.cfg.MTLS.Enabled() {
		doc["tls_client_certificate_bound_access_tokens"] = true
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Type", "application/json")
	writeJSONPublic(w, doc)
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/jwk-set+json")
	writeJSONPublic(w, s.keys.JWKS())
}

// clientRedirectURL builds an authorization response (RFC 6749 §4.1.2) carrying state and
// the RFC 9207 iss parameter.
func (s *Server) clientRedirectURL(redirectURI, state string, params url.Values) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return s.uiURL("error", url.Values{"code": {"invalid_request"}})
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", s.cfg.Issuer)
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) redirectToClient(w http.ResponseWriter, r *http.Request, redirectURI, state string, params url.Values) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, s.clientRedirectURL(redirectURI, state, params), http.StatusSeeOther)
}

func authErrorParams(code, desc string) url.Values {
	q := url.Values{"error": {code}}
	if desc != "" {
		q.Set("error_description", desc)
	}
	return q
}

func (s *Server) authError(w http.ResponseWriter, r *http.Request, p *store.AuthParams, code, desc string) {
	s.redirectToClient(w, r, p.RedirectURI, p.State, authErrorParams(code, desc))
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		s.errorPage(w, r, "invalid_request")
		return
	}
	get := func(k string) (string, bool) { return single(form, k) }

	// Until client and redirect URI are verified, errors are shown here, never redirected.
	clientID, ok := get("client_id")
	if !ok {
		s.errorPage(w, r, "invalid_request")
		return
	}
	cl, err := s.resolveClient(r.Context(), clientID)
	if err != nil || !cl.allowsGrant(config.GrantAuthCode) {
		s.errorPage(w, r, "invalid_client")
		return
	}
	redirectURI, ok := get("redirect_uri")
	if !ok || redirectURI == "" || !cl.matchRedirect(redirectURI) {
		s.errorPage(w, r, "invalid_redirect_uri")
		return
	}
	state, _ := get("state")
	p := &store.AuthParams{ClientID: cl.ID, RedirectURI: redirectURI, State: state}
	fail := func(code, desc string) { s.authError(w, r, p, code, desc) }

	for _, k := range []string{"response_type", "response_mode", "code_challenge", "code_challenge_method", "scope", "nonce", "prompt", "max_age", "resource"} {
		if _, ok := get(k); !ok && k != "resource" {
			fail("invalid_request", "duplicate parameter "+k)
			return
		}
	}
	if _, has := form["request"]; has {
		fail("request_not_supported", "")
		return
	}
	if _, has := form["request_uri"]; has {
		fail("request_uri_not_supported", "")
		return
	}
	if rt, _ := get("response_type"); rt != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	if rm, _ := get("response_mode"); rm != "" && rm != "query" {
		fail("invalid_request", "only response_mode=query is supported")
		return
	}
	challenge, _ := get("code_challenge")
	method, _ := get("code_challenge_method")
	if challenge == "" {
		fail("invalid_request", "PKCE code_challenge is required")
		return
	}
	if method != "S256" {
		fail("invalid_request", "code_challenge_method must be S256")
		return
	}
	if !pkceChallenge.MatchString(challenge) {
		fail("invalid_request", "malformed code_challenge")
		return
	}
	p.CodeChallenge = challenge

	resources := form["resource"]
	if len(resources) > 1 {
		fail("invalid_target", "only one resource per request is supported")
		return
	}
	var res *config.Resource
	if len(resources) == 1 {
		if res = s.cfg.Resource(resources[0]); res == nil || !cl.mayUseResource(res) {
			fail("invalid_target", "unknown resource")
			return
		}
		p.Resource = res.URL
	} else if cl.requiresResource() {
		fail("invalid_target", "the resource parameter (RFC 8707) is required")
		return
	}

	scope, _ := get("scope")
	scopes, err := s.resolveScopes(cl, res, scope)
	if err != nil {
		fail("invalid_scope", err.Error())
		return
	}
	p.Scopes = scopes
	p.Nonce, _ = get("nonce")
	if len(p.Nonce) > 512 || len(p.State) > 2048 {
		fail("invalid_request", "state or nonce too long")
		return
	}
	prompt, _ := get("prompt")
	for _, v := range strings.Fields(prompt) {
		if !slices.Contains([]string{"none", "login", "consent", "select_account"}, v) {
			fail("invalid_request", "unsupported prompt value")
			return
		}
	}
	if strings.Contains(prompt, "none") && len(strings.Fields(prompt)) > 1 {
		fail("invalid_request", "prompt=none cannot be combined")
		return
	}
	p.Prompt = prompt
	if ma, _ := get("max_age"); ma != "" {
		n, err := strconv.ParseInt(ma, 10, 64)
		if err != nil || n < 0 {
			fail("invalid_request", "invalid max_age")
			return
		}
		p.MaxAge = &n
	}

	browser := s.browserID(w, r)
	id, ix, err := s.store.CreateInteraction(r.Context(), "authorize", *p, store.Hash(browser), s.cfg.Tokens.InteractionTTL.D())
	if err != nil {
		s.log.Error("create interaction", "err", err)
		fail("server_error", "")
		return
	}

	sess, user := s.currentSession(r)
	fresh := sess != nil && !hasPrompt(p, "login") && !hasPrompt(p, "select_account") &&
		(p.MaxAge == nil || time.Now().Unix()-sess.AuthTime <= *p.MaxAge)
	if fresh {
		if err := s.store.SetInteractionUser(r.Context(), ix.IDHash, user.ID, sess.IDHash); err != nil {
			fail("server_error", "")
			return
		}
		ix.UserID, ix.SessionHash = user.ID, sess.IDHash
		s.proceed(w, r, id, ix, cl, user, sess)
		return
	}
	if hasPrompt(p, "none") {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		fail("login_required", "")
		return
	}
	s.startLogin(w, r, id)
}

func hasPrompt(p *store.AuthParams, v string) bool {
	return slices.Contains(strings.Fields(p.Prompt), v)
}

// startLogin goes straight to the only upstream, or to the UI's provider picker.
func (s *Server) startLogin(w http.ResponseWriter, r *http.Request, interactionID string) {
	http.Redirect(w, r, s.loginURL(interactionID), http.StatusSeeOther)
}

// loginURL is where a sign-in for the interaction starts: straight at the provider when
// it's the only way to sign in, else the sign-in page.
func (s *Server) loginURL(interactionID string) string {
	if len(s.cfg.Upstreams) == 1 && !s.cfg.LocalEnabled() && !s.cfg.PasskeysEnabled() {
		return s.cfg.URL("/login/" + s.cfg.Upstreams[0].ID + "?" + url.Values{"interaction": {interactionID}}.Encode())
	}
	return s.uiURL("login", url.Values{"i": {interactionID}})
}

func (s *Server) resolveScopes(cl *client, res *config.Resource, raw string) ([]string, error) {
	requested := strings.Fields(raw)
	if len(requested) == 0 {
		if res != nil {
			return slices.Clone(res.Scopes), nil
		}
		return []string{}, nil
	}
	var out []string
	for _, sc := range requested {
		ok := slices.Contains(standardScopes, sc) || slices.Contains(cl.ExtraScopes, sc) || (res != nil && slices.Contains(res.Scopes, sc))
		if !ok {
			return nil, &scopeError{sc}
		}
		if !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return out, nil
}

type scopeError struct{ scope string }

func (e *scopeError) Error() string { return "scope not available: " + e.scope }

// mayUse applies the access policy of the client and the resource.
func (s *Server) mayUse(cl *client, res *config.Resource, u *store.User) bool {
	if u.Disabled {
		return false
	}
	ids := s.userIDs(u)
	if cl.Access != nil && !cl.Access.Allows(ids, u.Email, u.EmailVerified) {
		return false
	}
	if res != nil && !res.Access.Allows(ids, u.Email, u.EmailVerified) {
		return false
	}
	return true
}

// userIDs are what access and role `subjects` rules match: the Gatehouse user ID and
// "<upstream>:<sub>" for each provider sign-in the user has now.
func (s *Server) userIDs(u *store.User) []string {
	keys, _ := s.store.IdentityKeys(context.Background(), u.ID)
	return append([]string{u.ID}, keys...)
}

func (s *Server) rolesFor(u *store.User) []string {
	return s.cfg.RolesFor(s.userIDs(u), u.Email, u.EmailVerified)
}

// proceed runs once the user is known: policy, then consent, then the code.
func (s *Server) proceed(w http.ResponseWriter, r *http.Request, interactionID string, ix *store.Interaction, cl *client, u *store.User, sess *store.Session) {
	p := &ix.Params
	res := s.cfg.Resource(p.Resource)
	if !s.mayUse(cl, res, u) {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource})
		s.authError(w, r, p, "access_denied", "this account may not use this application")
		return
	}
	need := !s.skipsConsent(cl, p.RedirectURI)
	if need && !hasPrompt(p, "consent") && !isLoopbackRedirect(p.RedirectURI) {
		if ok, _ := s.store.HasConsent(r.Context(), u.ID, cl.ID, p.Resource, p.Scopes); ok {
			need = false
		}
	}
	if need {
		if hasPrompt(p, "none") {
			s.store.CompleteInteraction(r.Context(), ix.IDHash)
			s.authError(w, r, p, "consent_required", "")
			return
		}
		http.Redirect(w, r, s.uiURL("consent", url.Values{"i": {interactionID}}), http.StatusSeeOther)
		return
	}
	s.issueCode(w, r, ix, cl, u, sess)
}

func (s *Server) issueCode(w http.ResponseWriter, r *http.Request, ix *store.Interaction, cl *client, u *store.User, sess *store.Session) {
	target, err := s.codeRedirect(r, ix, cl, u, sess)
	if err != nil {
		s.errorPage(w, r, "expired")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// codeRedirect completes the interaction, creates the authorization code and returns the
// client redirect URL carrying it.
func (s *Server) codeRedirect(r *http.Request, ix *store.Interaction, cl *client, u *store.User, sess *store.Session) (string, error) {
	p := &ix.Params
	done, err := s.store.CompleteInteraction(r.Context(), ix.IDHash)
	if err != nil {
		return "", err
	}
	if !done {
		return "", store.ErrNotFound
	}
	code, err := s.store.CreateCode(r.Context(), &store.AuthCode{
		ClientID: cl.ID, UserID: u.ID, SessionHash: sess.IDHash, RedirectURI: p.RedirectURI,
		CodeChallenge: p.CodeChallenge, Scopes: p.Scopes, Resource: p.Resource, Nonce: p.Nonce, AuthTime: sess.AuthTime, AMR: sess.AMR,
	}, s.cfg.Tokens.CodeTTL.D())
	if err != nil {
		return s.clientRedirectURL(p.RedirectURI, p.State, authErrorParams("server_error", "")), nil
	}
	s.audit(r, store.AuditEvent{Event: "code_issued", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource})
	return s.clientRedirectURL(p.RedirectURI, p.State, url.Values{"code": {code}}), nil
}
