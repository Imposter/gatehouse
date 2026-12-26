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
	"github.com/Imposter/gatehouse/internal/dpop"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

var standardScopes = []string{"openid", "profile", "email", "roles", "offline_access"}

var pkceChallenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	authMethods := []string{config.AuthNone, config.AuthSecretBasic, config.AuthSecretPost, config.AuthPrivateKeyJWT}
	if s.cfg().MTLS.Enabled() {
		if s.cfg().MTLS.Roots() != nil {
			authMethods = append(authMethods, config.AuthTLS)
		}
		authMethods = append(authMethods, config.AuthSelfSignedTLS)
	}
	assertionAlgs := keys.AssertionAlgorithms()
	doc := providerMetadata{
		AuthorizationChallengeEndpoint:         s.challengeEndpoint(),
		Issuer:                                 s.cfg().Issuer,
		AuthorizationEndpoint:                  s.cfg().URL("/authorize"),
		TokenEndpoint:                          s.cfg().URL("/token"),
		UserinfoEndpoint:                       s.cfg().URL("/userinfo"),
		JWKSURI:                                s.cfg().URL("/jwks.json"),
		RevocationEndpoint:                     s.cfg().URL("/revoke"),
		EndSessionEndpoint:                     s.cfg().URL("/logout"),
		ScopesSupported:                        s.cfg().AllScopes(),
		ResponseTypesSupported:                 []string{"code"},
		ResponseModesSupported:                 []string{"query", "query.jwt", "jwt"},
		AuthorizationSigningAlgs:               s.keys.Algorithms(),
		PAREndpoint:                            s.cfg().URL("/par"),
		RequirePAR:                             s.cfg().PAR.Required,
		RequestObjectSigningAlgs:               assertionAlgs,
		DPoPSigningAlgs:                        dpopAlgs(),
		GrantTypesSupported:                    []string{config.GrantAuthCode, config.GrantRefresh, config.GrantClientCreds, config.GrantTokenExchange, config.GrantDeviceCode, config.GrantCIBA},
		DeviceAuthorizationEndpoint:            s.cfg().URL("/device_authorization"),
		SubjectTypesSupported:                  []string{"public"},
		IDTokenSigningAlgs:                     s.keys.Algorithms(),
		TokenAuthMethods:                       authMethods,
		RevocationAuthMethods:                  authMethods,
		IntrospectionEndpoint:                  s.cfg().URL("/introspect"),
		IntrospectionAuthMethods:               authMethods[1:], // not none
		TokenAuthSigningAlgs:                   assertionAlgs,
		RevocationAuthSigningAlgs:              assertionAlgs,
		IntrospectionAuthSigningAlgs:           assertionAlgs,
		CodeChallengeMethodsSupported:          []string{"S256"},
		PromptValuesSupported:                  []string{"none", "login", "consent"},
		UILocalesSupported:                     s.offeredLocales(),
		ClaimsSupported:                        s.claimsSupported(),
		ClaimsParameterSupported:               s.cfg().ACREnabled(), // for acr only
		ACRValuesSupported:                     s.cfg().ACRValues(),
		RequestParameterSupported:              true,  // signed request objects only
		RequestURIParameterSupported:           false, // only PAR's URNs: request objects are never fetched
		ClientIDMetadataDocumentSupported:      *s.cfg().CIMD.Enabled,
		AuthorizationResponseISSParamSupported: true,
		CertificateBoundAccessTokens:           s.cfg().MTLS.Enabled(),
		BackchannelLogoutSupported:             true,
		BackchannelLogoutSessionSupported:      true,
		BackchannelAuthenticationEndpoint:      s.cfg().URL("/bc-authorize"),
		BackchannelTokenDeliveryModes:          []string{store.CIBAPoll, store.CIBAPing},
		BackchannelUserCodeParameterSupported:  false,
		BackchannelAuthenticationRequestAlgs:   assertionAlgs,
	}
	if s.cfg().AppAttestation() {
		doc.ChallengeEndpoint = s.cfg().URL(attestationChallengePath)
		doc.ClientAttestationAlgs = assertionAlgs
		// Not every client, nor every sign-in, needs one.
		doc.ClientAttestationPoPMethods = []string{"dpop_combined", "none"}
	}
	if s.cfg().DCR.Enabled {
		doc.RegistrationEndpoint = s.cfg().URL("/register")
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Type", "application/json")
	writeJSONPublic(w, doc)
}

// providerMetadata is the discovery document: OpenID Provider Metadata (OpenID Connect
// Discovery 1.0 §3) and OAuth Authorization Server Metadata (RFC 8414), with the
// extensions of RFC 8628 (device), RFC 8705 (mTLS), RFC 9207 (iss), CIMD, back-channel
// logout, CIBA and OAuth 2.0 for First-Party Applications (a draft).
type providerMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	// Present only when a client may use it (in_app_sign_in).
	AuthorizationChallengeEndpoint         string   `json:"authorization_challenge_endpoint,omitempty"`
	TokenEndpoint                          string   `json:"token_endpoint"`
	UserinfoEndpoint                       string   `json:"userinfo_endpoint"`
	JWKSURI                                string   `json:"jwks_uri"`
	RegistrationEndpoint                   string   `json:"registration_endpoint,omitempty"`
	RevocationEndpoint                     string   `json:"revocation_endpoint"`
	EndSessionEndpoint                     string   `json:"end_session_endpoint"`
	IntrospectionEndpoint                  string   `json:"introspection_endpoint"`
	DeviceAuthorizationEndpoint            string   `json:"device_authorization_endpoint"`
	ScopesSupported                        []string `json:"scopes_supported"`
	ResponseTypesSupported                 []string `json:"response_types_supported"`
	ResponseModesSupported                 []string `json:"response_modes_supported"`
	AuthorizationSigningAlgs               []string `json:"authorization_signing_alg_values_supported"`
	PAREndpoint                            string   `json:"pushed_authorization_request_endpoint"`
	RequirePAR                             bool     `json:"require_pushed_authorization_requests"`
	RequestObjectSigningAlgs               []string `json:"request_object_signing_alg_values_supported"`
	DPoPSigningAlgs                        []string `json:"dpop_signing_alg_values_supported"`
	GrantTypesSupported                    []string `json:"grant_types_supported"`
	SubjectTypesSupported                  []string `json:"subject_types_supported"`
	IDTokenSigningAlgs                     []string `json:"id_token_signing_alg_values_supported"`
	TokenAuthMethods                       []string `json:"token_endpoint_auth_methods_supported"`
	RevocationAuthMethods                  []string `json:"revocation_endpoint_auth_methods_supported"`
	IntrospectionAuthMethods               []string `json:"introspection_endpoint_auth_methods_supported"`
	TokenAuthSigningAlgs                   []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	RevocationAuthSigningAlgs              []string `json:"revocation_endpoint_auth_signing_alg_values_supported"`
	IntrospectionAuthSigningAlgs           []string `json:"introspection_endpoint_auth_signing_alg_values_supported"`
	CodeChallengeMethodsSupported          []string `json:"code_challenge_methods_supported"`
	PromptValuesSupported                  []string `json:"prompt_values_supported"`
	UILocalesSupported                     []string `json:"ui_locales_supported"`
	ClaimsSupported                        []string `json:"claims_supported"`
	ClaimsParameterSupported               bool     `json:"claims_parameter_supported"`
	ACRValuesSupported                     []string `json:"acr_values_supported,omitempty"`
	RequestParameterSupported              bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported           bool     `json:"request_uri_parameter_supported"`
	ClientIDMetadataDocumentSupported      bool     `json:"client_id_metadata_document_supported"`
	AuthorizationResponseISSParamSupported bool     `json:"authorization_response_iss_parameter_supported"`
	// Present (true) only when mTLS is configured.
	CertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	// OpenID Connect Back-Channel Logout 1.0: logout tokens carry sid (and sub).
	BackchannelLogoutSupported        bool `json:"backchannel_logout_supported"`
	BackchannelLogoutSessionSupported bool `json:"backchannel_logout_session_supported"`
	// OpenID Connect CIBA Core 1.0.
	BackchannelAuthenticationEndpoint     string   `json:"backchannel_authentication_endpoint"`
	BackchannelTokenDeliveryModes         []string `json:"backchannel_token_delivery_modes_supported"`
	BackchannelUserCodeParameterSupported bool     `json:"backchannel_user_code_parameter_supported"`
	BackchannelAuthenticationRequestAlgs  []string `json:"backchannel_authentication_request_signing_alg_values_supported"`
	// Attestation-based client authentication, as an additional signal (a draft). Present only
	// when a client has app attestation.
	ChallengeEndpoint           string   `json:"challenge_endpoint,omitempty"`
	ClientAttestationAlgs       []string `json:"client_attestation_signing_alg_values_supported,omitempty"`
	ClientAttestationPoPMethods []string `json:"client_attestation_pop_methods_supported,omitempty"`
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/jwk-set+json")
	writeJSONPublic(w, s.keys.JWKS())
}

// clientRedirectURL builds an authorization response (RFC 6749 §4.1.2) carrying state and
// the RFC 9207 iss parameter, or with response_mode=jwt a JARM response: all of them in
// one signed JWT, the response parameter.
func (s *Server) clientRedirectURL(p *store.AuthParams, params url.Values) string {
	u, err := url.Parse(p.RedirectURI)
	if err != nil {
		return s.uiURL("error", url.Values{"code": {"invalid_request"}})
	}
	q := u.Query()
	if p.ResponseMode == responseModeJWT {
		jwt, err := s.jarmResponse(p, params)
		if err != nil {
			s.log.Error("sign authorization response", "err", err)
			return s.uiURL("error", url.Values{"code": {"server_error"}})
		}
		q.Set("response", jwt)
		u.RawQuery = q.Encode()
		return u.String()
	}
	for k, v := range params {
		q[k] = v
	}
	if p.State != "" {
		q.Set("state", p.State)
	}
	q.Set("iss", s.cfg().Issuer)
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) redirectToClient(w http.ResponseWriter, r *http.Request, p *store.AuthParams, params url.Values) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, s.clientRedirectURL(p, params), http.StatusSeeOther)
}

func authErrorParams(code, desc string) url.Values {
	q := url.Values{"error": {code}}
	if desc != "" {
		q.Set("error_description", desc)
	}
	return q
}

func (s *Server) authError(w http.ResponseWriter, r *http.Request, p *store.AuthParams, code, desc string) {
	s.redirectToClient(w, r, p, authErrorParams(code, desc))
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		s.refuseSignIn(w, r, "invalid_request", "", "the request could not be parsed: "+err.Error())
		return
	}

	// Until client and redirect URI are verified, errors are shown here, never redirected.
	clientID, ok := single(form, "client_id")
	if !ok || clientID == "" {
		s.refuseSignIn(w, r, "invalid_request", form.Get("client_id"), "client_id is missing or given more than once")
		return
	}
	cl, err := s.resolveClient(r.Context(), clientID)
	if err != nil {
		s.refuseSignIn(w, r, "invalid_client", clientID, refusalReason(err))
		return
	}
	if !cl.allowsGrant(config.GrantAuthCode) {
		s.refuseSignIn(w, r, "invalid_client", clientID, "the client may not use the authorization_code grant")
		return
	}
	var p *store.AuthParams
	if form.Has("request_uri") {
		// A pushed request (RFC 9126): its parameters are the only ones that count.
		uri, ok := single(form, "request_uri")
		if !ok || form.Has("request") {
			s.refuseSignIn(w, r, "invalid_request", cl.ID, "request_uri given more than once, or with request")
			return
		}
		if p, err = s.takePushed(r.Context(), cl, uri); err != nil {
			s.refuseSignIn(w, r, "expired", cl.ID, "request_uri refused: "+err.Error())
			return
		}
		if p.RedirectURI, ok = cl.registeredRedirect(p.RedirectURI); !ok { // (the client's registration changed since)
			s.refuseSignIn(w, r, "invalid_redirect_uri", cl.ID, "the pushed request's redirect_uri is no longer registered: "+uriForLog(p.RedirectURI))
			return
		}
	} else {
		params, signed := form, false
		if form.Has("request") {
			// A request object (RFC 9101): only its parameters count.
			raw, ok := single(form, "request")
			if !ok {
				s.refuseSignIn(w, r, "invalid_request", cl.ID, "request given more than once")
				return
			}
			if params, err = s.requestObject(r.Context(), cl, raw); err != nil {
				s.refuseSignIn(w, r, "invalid_request", cl.ID, "request object refused: "+err.Error())
				return
			}
			signed = true
		}
		var perr *authReqError
		if p, perr = s.validateAuthRequest(cl, params); perr != nil {
			if perr.page {
				s.refuseSignIn(w, r, perr.code, cl.ID, perr.desc)
			} else {
				s.authError(w, r, p, perr.code, perr.desc)
			}
			return
		}
		if s.cfg().PAR.Required || cl.RequirePAR {
			s.authError(w, r, p, "invalid_request", "authorization requests must be pushed (PAR, RFC 9126)")
			return
		}
		if cl.RequireSigned && !signed {
			s.authError(w, r, p, "invalid_request", "authorization requests must be signed request objects (RFC 9101)")
			return
		}
	}
	fail := func(code, desc string) { s.authError(w, r, p, code, desc) }

	browser := s.browserID(w, r)
	id, ix, err := s.store.CreateInteraction(r.Context(), "authorize", *p, store.Hash(browser), s.cfg().Tokens.InteractionTTL.D())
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

// authReqError is why an authorization request was refused. With page set, the redirect URI
// isn't verified, so the error is shown on Gatehouse's error page.
type authReqError struct {
	code, desc string
	page       bool
}

// validateAuthRequest checks an authorization request's parameters (from the query or form,
// a request object, or a pushed request) for client cl. The params it returns, even with an
// error, say where (and how) to send an error, unless the error is for the error page.
func (s *Server) validateAuthRequest(cl *client, form url.Values) (*store.AuthParams, *authReqError) {
	get := func(k string) (string, bool) { return single(form, k) }
	requested, ok := get("redirect_uri")
	if !ok || requested == "" {
		return nil, &authReqError{code: "invalid_redirect_uri", desc: "redirect_uri is missing or given more than once", page: true}
	}
	// From here on, the URI the client registered: the response never goes to request text.
	redirectURI, ok := cl.registeredRedirect(requested)
	if !ok {
		return nil, &authReqError{code: "invalid_redirect_uri", desc: "redirect_uri is not one the client registered: " + uriForLog(requested), page: true}
	}
	return s.authRequestParams(cl, form, redirectURI)
}

// authRequestParams is validateAuthRequest after the redirect URI, which is taken as
// checked ("" when the response isn't a redirect: in-app sign-in, inapp.go).
func (s *Server) authRequestParams(cl *client, form url.Values, redirectURI string) (*store.AuthParams, *authReqError) {
	get := func(k string) (string, bool) { return single(form, k) }
	state, _ := get("state")
	p := &store.AuthParams{ClientID: cl.ID, RedirectURI: redirectURI, State: state}
	fail := func(code, desc string) (*store.AuthParams, *authReqError) {
		return p, &authReqError{code: code, desc: desc}
	}
	// The response mode first: later errors are sent the way the client asked.
	switch rm, ok := get("response_mode"); {
	case !ok:
		return fail("invalid_request", "duplicate parameter response_mode")
	case rm == "" || rm == "query":
	case rm == responseModeJWT || rm == "query.jwt": // JARM; query.jwt is jwt's default for code
		p.ResponseMode, p.ResponseAlg = responseModeJWT, s.responseAlg(cl)
	default:
		return fail("invalid_request", "response_mode must be query, query.jwt or jwt")
	}
	for _, k := range []string{"state", "response_type", "code_challenge", "code_challenge_method", "scope", "nonce", "prompt", "max_age", "dpop_jkt", "ui_locales", "organization", "acr_values", "claims"} {
		if _, ok := get(k); !ok {
			return fail("invalid_request", "duplicate parameter "+k)
		}
	}
	if rt, _ := get("response_type"); rt != "code" {
		return fail("unsupported_response_type", "only response_type=code is supported")
	}
	challenge, _ := get("code_challenge")
	method, _ := get("code_challenge_method")
	switch {
	case challenge == "" && method == "" && cl.pkceOptional():
		// pkce: optional, for a confidential client that sends no challenge: the code is
		// bound to the client by its authentication at the token endpoint.
	case challenge == "":
		return fail("invalid_request", "PKCE code_challenge is required")
	case method != "S256":
		return fail("invalid_request", "code_challenge_method must be S256")
	case !pkceChallenge.MatchString(challenge):
		return fail("invalid_request", "malformed code_challenge")
	default:
		p.CodeChallenge = challenge
	}
	if jkt, _ := get("dpop_jkt"); jkt != "" {
		if !dpop.ValidJKT(jkt) {
			return fail("invalid_request", "malformed dpop_jkt")
		}
		p.DPoPJKT = jkt
	}

	resources := form["resource"]
	if len(resources) > 1 {
		return fail("invalid_target", "only one resource per request is supported")
	}
	var res *config.Resource
	if len(resources) == 1 {
		if res = s.cfg().Resource(resources[0]); res == nil || !cl.mayUseResource(res) {
			return fail("invalid_target", "unknown resource")
		}
		p.Resource = res.URL
	} else if cl.requiresResource() {
		return fail("invalid_target", "the resource parameter (RFC 8707) is required")
	}

	scope, _ := get("scope")
	scopes, err := s.resolveScopes(cl, res, scope)
	if err != nil {
		return fail("invalid_scope", err.Error())
	}
	p.Scopes = scopes
	p.Nonce, _ = get("nonce")
	if len(p.Nonce) > 512 || len(p.State) > 2048 {
		return fail("invalid_request", "state or nonce too long")
	}
	prompt, _ := get("prompt")
	for _, v := range strings.Fields(prompt) {
		if !slices.Contains([]string{"none", "login", "consent", "select_account"}, v) {
			return fail("invalid_request", "unsupported prompt value")
		}
	}
	if strings.Contains(prompt, "none") && len(strings.Fields(prompt)) > 1 {
		return fail("invalid_request", "prompt=none cannot be combined")
	}
	p.Prompt = prompt
	acrValues, _ := get("acr_values")
	claims, _ := get("claims")
	if msg := s.parseACR(p, acrValues, claims); msg != "" {
		return fail("invalid_request", msg)
	}
	uiLocales, _ := get("ui_locales")
	p.UILocales = cleanUILocales(uiLocales) // a hint: tags Gatehouse can't read are ignored
	// The organization the sign-in is for (its ID or slug), for a client with organizations.
	if org, _ := get("organization"); org != "" && cl.orgMode() != "" {
		if len(org) > 128 {
			return fail("invalid_request", "organization too long")
		}
		p.Organization = org
	}
	if ma, _ := get("max_age"); ma != "" {
		n, err := strconv.ParseInt(ma, 10, 64)
		if err != nil || n < 0 {
			return fail("invalid_request", "invalid max_age")
		}
		p.MaxAge = &n
	}
	return p, nil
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
	if len(s.cfg().Upstreams) == 1 && !s.cfg().LocalEnabled() && !s.cfg().PasskeysEnabled() && !s.cfg().DirectoryPasswords() {
		return s.cfg().URL("/login/" + s.cfg().Upstreams[0].ID + "?" + url.Values{"interaction": {interactionID}}.Encode())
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
		ok := slices.Contains(standardScopes, sc) || slices.Contains(cl.ExtraScopes, sc) || (res != nil && slices.Contains(res.Scopes, sc)) ||
			sc == "groups" && cl.groupsFormat() != "" || sc == "organization" && cl.orgMode() != ""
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
	p := s.principalOf(context.Background(), u)
	if cl.Access != nil && !cl.Access.Allows(&p.sub) {
		return false
	}
	if res != nil && !res.Access.Allows(&p.sub) {
		return false
	}
	return true
}

// proceed runs once the user is known: policy, then consent, then the code.
func (s *Server) proceed(w http.ResponseWriter, r *http.Request, interactionID string, ix *store.Interaction, cl *client, u *store.User, sess *store.Session) {
	p := &ix.Params
	res := s.cfg().Resource(p.Resource)
	if !s.mayUse(cl, res, u) {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource})
		s.authError(w, r, p, "access_denied", "this account may not use this application")
		return
	}
	if !s.proceedACR(w, r, ix, cl, u, sess) {
		return
	}
	if !s.proceedActions(w, r, interactionID, ix, u, sess) {
		return
	}
	if !s.proceedOrg(w, r, interactionID, ix, cl, u, sess) {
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
		s.refuseSignIn(w, r, "expired", cl.ID, "issuing the code failed: "+err.Error())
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
	code, err := s.newCode(r, p, cl, u, sess)
	if err != nil {
		return s.clientRedirectURL(p, authErrorParams("server_error", "")), nil
	}
	return s.clientRedirectURL(p, url.Values{"code": {code}}), nil
}

// newCode makes an authorization code for a finished authorization request.
func (s *Server) newCode(r *http.Request, p *store.AuthParams, cl *client, u *store.User, sess *store.Session) (string, error) {
	code, err := s.store.CreateCode(r.Context(), &store.AuthCode{
		ClientID: cl.ID, UserID: u.ID, SessionHash: sess.IDHash, RedirectURI: p.RedirectURI,
		CodeChallenge: p.CodeChallenge, Scopes: p.Scopes, Resource: p.Resource, Nonce: p.Nonce, AuthTime: sess.AuthTime, AMR: sess.AMR,
		DPoPJKT: p.DPoPJKT, OrgID: p.OrgID, Attested: p.Attestation == attestationVerified,
	}, s.cfg().Tokens.CodeTTL.D())
	if err != nil {
		return "", err
	}
	s.audit(r, store.AuditEvent{Event: "code_issued", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource})
	return code, nil
}
