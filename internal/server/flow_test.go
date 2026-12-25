package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/verifier"
)

func TestDiscovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		res, err := http.Get(e.issuer + path)
		if err != nil {
			t.Fatal(err)
		}
		var m metadata
		json.NewDecoder(res.Body).Decode(&m)
		res.Body.Close()
		if m.Issuer != e.issuer || !m.ClientIDMetadataDocumentSupported || !m.AuthorizationResponseISSParameterSupported {
			t.Errorf("%s: %+v", path, m)
		}
		if got := m.CodeChallengeMethodsSupported; len(got) != 1 || got[0] != "S256" {
			t.Errorf("PKCE methods %v", got)
		}
		if m.RegistrationEndpoint != "" {
			t.Error("DCR must be off by default")
		}
	}
	res, _ := http.Get(e.issuer + "/jwks.json")
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(res.Body).Decode(&jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 3 {
		t.Errorf("jwks has %d keys, want one per enabled algorithm", len(jwks.Keys))
	}
	for _, k := range jwks.Keys {
		if !k.IsPublic() || k.KeyID == "" || k.Algorithm == "" {
			t.Errorf("jwk %+v", k)
		}
	}
}

// A confidential OIDC web client: ID token with nonce, userinfo, roles, SSO reuse.
func TestOIDCWebClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email profile offline_access", nonce: "n-123"}
	tok := b.loginTokens(a) // first-party: no consent page
	if tok.TokenType != "Bearer" || tok.RefreshToken == "" || tok.IDToken == "" {
		t.Fatalf("tokens %v", tok)
	}
	id := idtClaims(t, tok.IDToken)
	if id.Audience != "web" || id.Nonce != "n-123" || id.Email != "alice@example.com" || id.Issuer != e.issuer || id.AccessHash == "" {
		t.Errorf("id token %v", id)
	}
	at := atClaims(t, tok.AccessToken)
	if at.Audience != "web" || at.ClientID != "web" || at.Subject != id.Subject {
		t.Errorf("access token %v", at)
	}
	if roles := at.Roles; len(roles) != 1 || roles[0] != "admin" {
		t.Errorf("roles %v", at.Roles)
	}

	req, _ := http.NewRequest("GET", e.issuer+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	res, _ := http.DefaultClient.Do(req)
	var ui userinfo
	json.NewDecoder(res.Body).Decode(&ui)
	if res.StatusCode != 200 || ui.Subject != id.Subject || ui.Email != "alice@example.com" || ui.Name != "Alice" {
		t.Errorf("userinfo %d %v", res.StatusCode, ui)
	}

	// Second authorization in the same browser: SSO, no new upstream login.
	logins := e.idp.logins
	a2 := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
	u := b.follow(e.authorizeURL(a2))
	e.codeFrom(u, a2)
	if e.idp.logins != logins {
		t.Error("SSO session was not reused")
	}
	// prompt=login forces a new upstream login.
	a3 := &authReq{clientID: "web", redirect: webRedirect, scope: "openid", prompt: "login"}
	e.codeFrom(b.follow(e.authorizeURL(a3)), a3)
	if e.idp.logins != logins+1 {
		t.Error("prompt=login did not log in again")
	}
	// prompt=none in a fresh browser fails with login_required at the client.
	a4 := &authReq{clientID: "web", redirect: webRedirect, scope: "openid", prompt: "none"}
	u = e.browser().follow(e.authorizeURL(a4))
	if u.Query().Get("error") != "login_required" || u.Query().Get("iss") != e.issuer {
		t.Errorf("prompt=none: %s", u)
	}
}

// The MCP flow: a CIMD client (Claude Code, loopback redirect on any port) with a resource.
func TestMCPClientCIMD(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	a := &authReq{clientID: claudeCodeCIMD, redirect: "http://127.0.0.1:53111/callback", resource: resourceURL, scope: "mcp:tools"}
	u := b.follow(e.authorizeURL(a))
	if u.Path != "/ui/consent" {
		t.Fatalf("loopback clients always see consent, got %s", u)
	}
	_, ix := b.interaction(u.Query().Get("i"))
	if !ix.Loopback || ix.Resource == nil || ix.Resource.URL != resourceURL || ix.Client == nil || ix.Client.Name != "Claude Code" {
		t.Errorf("interaction %+v", ix)
	}
	u = b.consent(u, "allow", true)
	if u.Host != "127.0.0.1:53111" {
		t.Fatalf("redirected to %s", u)
	}
	_, tok := e.redeemCode(a, e.codeFrom(u, a))
	at := atClaims(t, tok.AccessToken)
	if at.Audience != resourceURL || at.Scope != "mcp:tools" || at.ClientID != claudeCodeCIMD {
		t.Errorf("access token %v", at)
	}
	if tok.IDToken != "" {
		t.Error("no openid scope, so no ID token")
	}

	// Loopback consent is never remembered: the next authorization asks again.
	a2 := &authReq{clientID: claudeCodeCIMD, redirect: "http://localhost:4000/callback", resource: resourceURL}
	if u := b.follow(e.authorizeURL(a2)); u.Path != "/ui/consent" {
		t.Errorf("consent was skipped for a loopback client: %s", u)
	}

	// The resource server accepts it with an exact audience check.
	rs := newResourceServer(t, e, resourceURL)
	if st := rs.call(tok.AccessToken); st != 200 {
		t.Errorf("resource server: %d", st)
	}
	other := newResourceServer(t, e, otherRes)
	if st := other.call(tok.AccessToken); st != 401 {
		t.Errorf("a token for %s was accepted by %s: %d", resourceURL, otherRes, st)
	}
}

// Claude on the web (claude.ai CIMD, consent skipped by consent_skip_hosts).
func TestMCPClaudeWebSkipsConsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL}
	tok := e.browser().loginTokens(a)
	if atClaims(t, tok.AccessToken).Audience != resourceURL {
		t.Error("aud")
	}
	if e.cimd.hits[claudeWebCIMD] != 1 {
		t.Errorf("metadata fetched %d times, want 1 (cached)", e.cimd.hits[claudeWebCIMD])
	}
}

func TestAuthorizeRejections(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	errAt := func(a *authReq) string {
		t.Helper()
		res := b.get(e.authorizeURL(a))
		loc, _ := url.Parse(res.Header.Get("Location"))
		if loc.Path == "/ui/error" {
			return "page:" + loc.Query().Get("code")
		}
		return loc.Query().Get("error")
	}
	cases := []struct {
		name string
		a    *authReq
		want string
	}{
		{"unknown client", &authReq{clientID: "nope", redirect: webRedirect}, "page:invalid_client"},
		{"wrong redirect", &authReq{clientID: "web", redirect: "https://evil.example.com/cb"}, "page:invalid_redirect_uri"},
		{"redirect prefix", &authReq{clientID: "web", redirect: webRedirect + "/x"}, "page:invalid_redirect_uri"},
		{"CIMD redirect on another host", &authReq{clientID: claudeWebCIMD, redirect: "https://evil.example.com/cb", resource: resourceURL}, "page:invalid_redirect_uri"},
		{"CIMD not allowlisted", &authReq{clientID: "https://evil.example.com/meta.json", redirect: "https://evil.example.com/cb"}, "page:invalid_client"},
		{"MCP client without resource", &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback"}, "invalid_target"},
		{"unknown resource", &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: "https://unknown.example.com/mcp"}, "invalid_target"},
		{"resource not allowed for client", &authReq{clientID: "spa", redirect: "https://spa.example.com/cb", resource: otherRes}, "invalid_target"},
		{"unknown scope", &authReq{clientID: "web", redirect: webRedirect, scope: "openid admin:all"}, "invalid_scope"},
		{"plain PKCE", &authReq{clientID: "web", redirect: webRedirect, extra: url.Values{"code_challenge_method": {"plain"}}}, "invalid_request"},
		{"no PKCE", &authReq{clientID: "web", redirect: webRedirect, extra: url.Values{"code_challenge": {""}}}, "invalid_request"},
		{"implicit", &authReq{clientID: "web", redirect: webRedirect, extra: url.Values{"response_type": {"token"}}}, "unsupported_response_type"},
		{"request object", &authReq{clientID: "web", redirect: webRedirect, extra: url.Values{"request": {"x.y.z"}}}, "page:invalid_request"}, // not signed by the client's keys
		{"duplicate param", &authReq{clientID: "web", redirect: webRedirect, extra: url.Values{"scope": {"openid", "email"}}}, "invalid_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := errAt(c.a); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestAccessPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.idp.setUser(fakeUser{Sub: "mallory", Email: "mallory@evil.test", Verified: true})
	a := &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL}
	u := e.browser().follow(e.authorizeURL(a))
	if u.Query().Get("error") != "access_denied" {
		t.Errorf("outsider got %s", u)
	}
	// An unverified email never matches a domain rule.
	e.idp.setUser(fakeUser{Sub: "eve", Email: "eve@example.com", Verified: false})
	u = e.browser().follow(e.authorizeURL(a))
	if u.Query().Get("error") != "access_denied" {
		t.Errorf("unverified email got %s", u)
	}
}

func TestConsentDenyAndCSRF(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	a := &authReq{clientID: "spa", redirect: "https://spa.example.com/cb", resource: resourceURL}
	u := b.follow(e.authorizeURL(a))
	id := u.Query().Get("i")
	_, ix := b.interaction(id)

	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/consent", "", map[string]any{"decision": "allow"}); st != 403 {
		t.Errorf("no CSRF token: %d", st)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/consent", "wrong", map[string]any{"decision": "allow"}); st != 403 {
		t.Errorf("wrong CSRF token: %d", st)
	}
	// Cross-site request with the right token is still refused.
	req, _ := http.NewRequest("POST", e.issuer+"/api/v1/interactions/"+id+"/consent", strings.NewReader(`{"decision":"allow"}`))
	req.Header.Set("X-CSRF-Token", ix.CSRF)
	req.Header.Set("Origin", "https://evil.example.com")
	if res, _ := b.c.Do(req); res.StatusCode != 403 {
		t.Errorf("foreign Origin: %d", res.StatusCode)
	}
	// Another browser cannot see or answer the interaction.
	other := e.browser()
	if st, _ := other.interaction(id); st != 403 {
		t.Errorf("other browser: %d", st)
	}
	u = b.consent(u, "deny", false)
	if u.Query().Get("error") != "access_denied" || u.Query().Get("state") != a.state || u.Query().Get("iss") != e.issuer {
		t.Errorf("deny redirect %s", u)
	}
	// The interaction is finished.
	if st, _ := b.interaction(id); st != 404 {
		t.Errorf("finished interaction: %d", st)
	}
}

func TestRememberedConsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	a := &authReq{clientID: "spa", redirect: "https://spa.example.com/cb", resource: resourceURL, scope: "mcp:tools"}
	u := b.consent(b.follow(e.authorizeURL(a)), "allow", true)
	e.codeFrom(u, a)
	a2 := &authReq{clientID: "spa", redirect: "https://spa.example.com/cb", resource: resourceURL, scope: "mcp:tools"}
	e.codeFrom(b.follow(e.authorizeURL(a2)), a2) // no consent page
	// More scopes than remembered: ask again.
	a3 := &authReq{clientID: "spa", redirect: "https://spa.example.com/cb", resource: resourceURL, scope: "mcp:tools email"}
	if u := b.follow(e.authorizeURL(a3)); u.Path != "/ui/consent" {
		t.Errorf("new scope did not ask for consent: %s", u)
	}
}

func TestTokenEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	newCode := func() (*authReq, string) {
		a := &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL}
		return a, e.codeFrom(b.follow(e.authorizeURL(a)), a)
	}

	t.Run("wrong verifier", func(t *testing.T) {
		a, code := newCode()
		a.verifier, _ = pkce()
		if st, out := e.redeemCode(a, code); st != 400 || out.Error != "invalid_grant" {
			t.Errorf("%d %v", st, out)
		}
	})
	t.Run("wrong redirect", func(t *testing.T) {
		a, code := newCode()
		a.redirect = "https://claude.ai/other"
		if st, out := e.redeemCode(a, code); st != 400 || out.Error != "invalid_grant" {
			t.Errorf("%d %v", st, out)
		}
	})
	t.Run("wrong resource", func(t *testing.T) {
		a, code := newCode()
		a.resource = otherRes
		if st, out := e.redeemCode(a, code); st != 400 || out.Error != "invalid_target" {
			t.Errorf("%d %v", st, out)
		}
	})
	t.Run("other client", func(t *testing.T) {
		a, code := newCode()
		a.clientID = claudeCodeCIMD
		if st, _ := e.redeemCode(a, code); st != 400 {
			t.Errorf("%d", st)
		}
	})
	t.Run("code reuse revokes the grant", func(t *testing.T) {
		a, code := newCode()
		_, tok := e.redeemCode(a, code)
		if st, out := e.redeemCode(a, code); st != 400 || out.Error != "invalid_grant" {
			t.Fatalf("reuse: %d %v", st, out)
		}
		if st, _ := e.refreshTokens(a.clientID, tok.RefreshToken, ""); st != 400 {
			t.Errorf("refresh after code reuse: %d", st)
		}
	})
	t.Run("refresh rotation and reuse detection", func(t *testing.T) {
		a, code := newCode()
		_, tok := e.redeemCode(a, code)
		rt1 := tok.RefreshToken
		st, tok2 := e.refreshTokens(a.clientID, rt1, "")
		if st != 200 || tok2.RefreshToken == rt1 {
			t.Fatalf("rotate: %d %v", st, tok2)
		}
		if atClaims(t, tok2.AccessToken).Audience != resourceURL {
			t.Error("refreshed token lost its audience")
		}
		rt2 := tok2.RefreshToken
		// Replaying rt1 is detected and kills the family, rt2 included.
		if st, _ := e.refreshTokens(a.clientID, rt1, ""); st != 400 {
			t.Errorf("replay: %d", st)
		}
		if st, _ := e.refreshTokens(a.clientID, rt2, ""); st != 400 {
			t.Errorf("rt2 after replay: %d", st)
		}
		events, _ := e.store.AuditEvents(context.Background(), "refresh_reuse_detected", 10)
		if len(events) == 0 {
			t.Error("reuse not audited")
		}
	})
	t.Run("refresh with another resource", func(t *testing.T) {
		a, code := newCode()
		_, tok := e.redeemCode(a, code)
		if st, out := e.refreshTokens(a.clientID, tok.RefreshToken, otherRes); st != 400 || out.Error != "invalid_target" {
			t.Errorf("%d %v", st, out)
		}
	})
	t.Run("confidential client needs its secret", func(t *testing.T) {
		a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
		code := e.codeFrom(b.follow(e.authorizeURL(a)), a)
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {a.redirect}, "code_verifier": {a.verifier}}
		if st, out := e.requestToken(form, "web", "wrong"); st != 401 || out.Error != "invalid_client" {
			t.Errorf("%d %v", st, out)
		}
	})
	t.Run("revocation", func(t *testing.T) {
		a, code := newCode()
		_, tok := e.redeemCode(a, code)
		form := url.Values{"token": {tok.RefreshToken}, "client_id": {a.clientID}}
		res, _ := http.PostForm(e.issuer+"/revoke", form)
		if res.StatusCode != 200 {
			t.Errorf("revoke: %d", res.StatusCode)
		}
		if st, _ := e.refreshTokens(a.clientID, tok.RefreshToken, ""); st != 400 {
			t.Errorf("refresh after revoke: %d", st)
		}
	})
}

func TestUserinfoNeedsOpenID(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL}
	tok := e.browser().loginTokens(a)
	req, _ := http.NewRequest("GET", e.issuer+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	res, _ := http.DefaultClient.Do(req)
	// A token for a resource server is refused outright (that server could replay it).
	if res.StatusCode != 401 {
		t.Errorf("userinfo with a resource token: %d", res.StatusCode)
	}
	req.Header.Set("Authorization", "Bearer nope")
	res, _ = http.DefaultClient.Do(req)
	if res.StatusCode != 401 {
		t.Errorf("bad token: %d", res.StatusCode)
	}
}

func TestAccountAndLogout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	if st, out := b.call("GET", "/api/v1/account", "", nil); st != 401 || out.LoginURL == "" {
		t.Fatalf("signed out: %d %v", st, out)
	}
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email"}
	tok := b.loginTokens(a)
	st, acc := b.account()
	if st != 200 || len(acc.Apps) != 1 || len(acc.Sessions) != 1 {
		t.Fatalf("account %d %+v", st, acc)
	}
	app := acc.Apps[0]
	csrf := acc.CSRF
	if st, _ := b.call("DELETE", "/api/v1/account/grants/"+app.GrantID, "", nil); st != 403 {
		t.Errorf("revoke without CSRF: %d", st)
	}
	if st, _ := b.call("DELETE", "/api/v1/account/grants/"+app.GrantID, csrf, nil); st != 204 {
		t.Errorf("revoke: %d", st)
	}
	if st, _ := e.refreshTokens("web", tok.RefreshToken, ""); st != 400 {
		t.Errorf("refresh after the user revoked the app: %d", st)
	}

	// RP-initiated logout with a matching id_token_hint logs out at once.
	tok = b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	q := url.Values{"id_token_hint": {tok.IDToken}, "post_logout_redirect_uri": {"https://app.example.com/bye"}, "state": {"s1"}}
	u := b.follow(e.issuer + "/logout?" + q.Encode())
	if u.String() != "https://app.example.com/bye?state=s1" {
		t.Errorf("logout redirect %s", u)
	}
	if st, _ := b.call("GET", "/api/v1/account", "", nil); st != 401 {
		t.Errorf("still signed in after logout: %d", st)
	}
	// An unregistered post-logout URI is refused.
	q.Set("post_logout_redirect_uri", "https://evil.example.com/")
	if u := b.follow(e.issuer + "/logout?" + q.Encode()); u.Query().Get("code") != "invalid_redirect_uri" {
		t.Errorf("open redirect on logout: %s", u)
	}
	// Without a hint the user confirms in the UI.
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	u = b.follow(e.issuer + "/logout")
	if u.Path != "/ui/logout" {
		t.Fatalf("logout without hint: %s", u)
	}
	id := u.Query().Get("i")
	_, ix := b.interaction(id)
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/logout", ix.CSRF, nil); st != 200 || !strings.HasSuffix(out.Redirect, "/ui/logged-out") {
		t.Errorf("confirm logout %d %v", st, out)
	}
}

func TestDisabledUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	tok := b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	sub := atClaims(t, tok.AccessToken).Subject
	req, _ := http.NewRequest("POST", e.issuer+"/admin/api/v1/users/"+sub+"/disable", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != 204 {
		t.Fatalf("disable: %d", res.StatusCode)
	}
	if st, _ := e.refreshTokens("web", tok.RefreshToken, ""); st != 400 {
		t.Errorf("disabled user refreshed: %d", st)
	}
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
	if u := b.follow(e.authorizeURL(a)); u.Query().Get("error") != "access_denied" && u.Query().Get("code") != "access_denied" {
		t.Errorf("disabled user signed in: %s", u)
	}
}

func TestAdminAPI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.browser().loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	get := func(token, path string) (int, reply) { return fetchJSON(t, e.issuer+path, token) }
	if st, _ := get("", "/admin/api/v1/users"); st != 401 {
		t.Errorf("no token: %d", st)
	}
	if st, _ := get("wrong", "/admin/api/v1/users"); st != 401 {
		t.Errorf("wrong token: %d", st)
	}
	st, out := get(adminToken, "/admin/api/v1/users")
	var users struct{ Users []store.User }
	out.into(&users)
	if st != 200 || len(users.Users) != 1 {
		t.Errorf("users %d %v", st, out)
	}
	st, out = get(adminToken, "/admin/api/v1/audit?event=login")
	var audit struct{ Events []store.AuditEvent }
	out.into(&audit)
	if st != 200 || len(audit.Events) == 0 {
		t.Errorf("audit %d %v", st, out)
	}
	if st, _ := get(adminToken, "/admin/api/v1/grants"); st != 200 {
		t.Errorf("grants %d", st)
	}
}

func TestUpstreamDenied(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.idp.deny = true
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
	u := e.browser().follow(e.authorizeURL(a))
	if u.Query().Get("error") != "access_denied" || u.Query().Get("state") != a.state {
		t.Errorf("upstream denial: %s", u)
	}
}

func TestUpstreamCallbackNeedsSameBrowser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
	// Walk to the upstream redirect by hand, then complete it in another browser.
	res := b.get(e.authorizeURL(a))
	res = b.get(res.Header.Get("Location")) // /login/test
	res = b.get(res.Header.Get("Location")) // fake IdP authorize
	callback := res.Header.Get("Location")  // /callback/test?code=...
	res = e.browser().get(callback)
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Query().Get("code") != "wrong_browser" && loc.Query().Get("code") != "expired" {
		t.Errorf("login CSRF: callback in another browser went to %s", loc)
	}
}

func TestSecurityHeadersAndUI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	res, _ := http.Get(e.issuer + "/ui/consent")
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("ui page %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	csp := res.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Error("CSP allows inline code")
	}
	// The page gets a fresh style nonce, in its header and its <meta>, and a new one each time.
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	m := regexp.MustCompile(`<meta name="gh-style-nonce" content="([A-Za-z0-9+/=]{24})">`).FindSubmatch(body)
	if m == nil || !strings.Contains(csp, "style-src 'self' 'nonce-"+string(m[1])+"';") {
		t.Errorf("style nonce: CSP %q, page %q", csp, body)
	}
	if again, _ := http.Get(e.issuer + "/ui/consent"); again.Header.Get("Content-Security-Policy") == csp {
		t.Error("style nonce reused")
	} else {
		again.Body.Close()
	}
	if res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("frame/nosniff headers")
	}
	if res, _ := http.Get(e.issuer + "/ui/../../etc/passwd"); res.StatusCode == 200 {
		t.Error("path traversal")
	}
	if res, _ := http.Get(e.issuer + "/ui/nope"); res.StatusCode != 404 {
		t.Errorf("unknown page %d", res.StatusCode)
	}
	res, _ = http.Get(e.issuer + "/ui/assets/app-1.js")
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("asset %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	// The bundled font: served from 'self' (the CSP's font-src) as a font.
	res, _ = http.Get(e.issuer + "/ui/assets/inter-1.woff2")
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "font/woff2" {
		t.Errorf("font %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
}

func TestThemes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	res, _ := http.Get(e.issuer + "/theme/default/theme.css")
	buf := new(strings.Builder)
	b := make([]byte, 1<<16)
	n, _ := res.Body.Read(b)
	buf.Write(b[:n])
	css := buf.String()
	if res.Header.Get("Content-Type") != "text/css; charset=utf-8" || !strings.Contains(css, "--gh-color-primary:") || !strings.Contains(css, "prefers-color-scheme: dark") {
		t.Errorf("theme.css %q: %s", res.Header.Get("Content-Type"), css)
	}
	res, _ = http.Get(e.issuer + "/theme/default/theme.json")
	var th themeInfo
	json.NewDecoder(res.Body).Decode(&th)
	if th.ID != "default" || !strings.HasSuffix(th.Logo, "/theme/default/assets/logo.svg") {
		t.Errorf("theme.json %+v", th)
	}
	res, _ = http.Get(th.Logo)
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/svg+xml" {
		t.Errorf("logo %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Error("theme assets must be sandboxed (SVG can carry script)")
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "")
	l := limits.NewLimiter(3)
	for i := range 3 {
		if !l.Allow("1.2.3.4") {
			t.Fatalf("request %d refused", i)
		}
	}
	if l.Allow("1.2.3.4") {
		t.Error("4th request allowed")
	}
	if !l.Allow("5.6.7.8") {
		t.Error("limit leaked across IPs")
	}
	_ = e
}

func TestDCR(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "dcr: {enabled: true, max_clients: 2, redirect_hosts: [claude.ai]}\n")
	reg := func(body string) (int, dcrResponse) {
		res, err := http.Post(e.issuer+"/register", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var out dcrResponse
		json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	if st, _ := reg(`{"redirect_uris":["https://evil.example.com/cb"]}`); st != 400 {
		t.Errorf("foreign redirect host: %d", st)
	}
	st, out := reg(`{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}`)
	if st != 201 || !strings.HasPrefix(out.ClientID, "dcr_") || out.ClientSecret != "" {
		t.Fatalf("register: %d %v", st, out)
	}
	a := &authReq{clientID: out.ClientID, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL}
	b := e.browser()
	u := b.follow(e.authorizeURL(a))
	if u.Path == "/ui/consent" {
		u = b.consent(u, "allow", false)
	}
	if _, tok := e.redeemCode(a, e.codeFrom(u, a)); atClaims(t, tok.AccessToken).Audience != resourceURL {
		t.Error("dcr token aud")
	}
	// At the cap, a registration replaces the oldest client that was never used and is
	// past its grace period; the one that completed an authorization stays.
	_, unused := reg(`{"redirect_uris":["http://127.0.0.1/cb"]}`)
	if st, _ := reg(`{"redirect_uris":["http://127.0.0.1/cb"]}`); st != 400 {
		t.Errorf("registration evicted a client still in its grace period: %d", st)
	}
	execDB(t, e, `UPDATE dcr_clients SET created_at = created_at - 3600 WHERE client_id = ?`, unused.ClientID)
	if st, _ := reg(`{"redirect_uris":["http://127.0.0.1/cb"]}`); st != 201 {
		t.Errorf("registration at the cap: %d", st)
	}
	if _, err := e.store.DCRClient(context.Background(), unused.ClientID); err == nil {
		t.Error("unused client not replaced")
	}
	if _, err := e.store.DCRClient(context.Background(), a.clientID); err != nil {
		t.Error("used client was replaced")
	}
}

// ---- resource server for the end-to-end audience check ----------------------------------

type resourceServer struct {
	t   *testing.T
	srv *httptest.Server
}

func newResourceServer(t *testing.T, e *env, audience string) *resourceServer {
	v, err := verifier.New(verifier.Config{Issuer: e.issuer, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if verifier.FromContext(r.Context()).Subject == "" {
			w.WriteHeader(500)
		}
	})))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &resourceServer{t: t, srv: srv}
}

func (rs *resourceServer) call(token string) int {
	req, _ := http.NewRequest("POST", rs.srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		rs.t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode == 401 && !strings.Contains(res.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		rs.t.Error("401 without resource_metadata")
	}
	return res.StatusCode
}

func TestRateLimitHTTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "")
	e.gh.limits["token"].PerMinute = 2
	var last int
	for range 3 {
		last, _ = e.requestToken(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {"spa"}}, "", "")
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("third request: %d, want 429", last)
	}
}

// joseHeader is the part of a JWT's header the tests check.
type joseHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

func jwtHeader(t *testing.T, tok string) joseHeader {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var h joseHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// Each client and resource can choose its algorithm; ES256 is the default.
func TestSigningAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnv(t) // the base config enables ES256, RS256 and EdDSA
	res, _ := http.Get(e.issuer + "/.well-known/openid-configuration")
	var m metadata
	json.NewDecoder(res.Body).Decode(&m)
	if algs := m.IDTokenSigningAlgValuesSupported; len(algs) != 3 || algs[0] != "ES256" {
		t.Errorf("advertised %v", algs)
	}
	tok := e.browser().loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	if h := jwtHeader(t, tok.IDToken); h.Alg != "ES256" || h.Typ != "JWT" {
		t.Errorf("default ID token header %v", h)
	}
	if h := jwtHeader(t, tok.AccessToken); h.Alg != "ES256" || h.Typ != "at+jwt" {
		t.Errorf("default access token header %v", h)
	}

	e.cfg.Client("web").SigningAlg = "RS256"
	e.cfg.Resource(resourceURL).SigningAlg = "EdDSA"
	tok = e.browser().loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	if h := jwtHeader(t, tok.IDToken); h.Alg != "RS256" {
		t.Errorf("client signing_alg ignored: %v", h)
	}
	a := &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL}
	tok = e.browser().loginTokens(a)
	if h := jwtHeader(t, tok.AccessToken); h.Alg != "EdDSA" {
		t.Errorf("resource signing_alg ignored: %v", h)
	}
	if st := newResourceServer(t, e, resourceURL).call(tok.AccessToken); st != 200 {
		t.Errorf("resource server rejected an EdDSA token: %d", st)
	}
}

// Claude's real metadata document lists jwt-bearer, which Gatehouse doesn't support: the
// sign-in works, and the client still can't use anything but the code and refresh grants.
func TestMCPClaudeWebExtraGrantTypes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cimd.mu.Lock()
	// As https://claude.ai/oauth/mcp-oauth-client-metadata served it in December 2026.
	e.cimd.docs[claudeWebCIMD] = `{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
	e.cimd.mu.Unlock()
	a := &authReq{clientID: claudeWebCIMD, redirect: "https://claude.ai/api/mcp/auth_callback", resource: resourceURL}
	tok := e.browser().loginTokens(a)
	if atClaims(t, tok.AccessToken).Audience != resourceURL || tok.RefreshToken == "" {
		t.Fatalf("tokens %+v", tok)
	}
	cl, err := e.gh.resolveClient(e.ctx(), claudeWebCIMD)
	if err != nil {
		t.Fatal(err)
	}
	if cl.allowsGrant("urn:ietf:params:oauth:grant-type:jwt-bearer") || !cl.allowsGrant("refresh_token") {
		t.Errorf("grants %v", cl.GrantTypes)
	}
}

// A registration listing a grant type Gatehouse doesn't support gets the ones it does;
// one listing none of them is refused.
func TestDCRExtraGrantTypes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "dcr: {enabled: true, redirect_hosts: [claude.ai]}\n")
	reg := func(body string) (int, map[string]any) {
		res, err := http.Post(e.issuer+"/register", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	st, out := reg(`{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"]}`)
	if st != 201 {
		t.Fatalf("register: %d %v", st, out)
	}
	if g, _ := json.Marshal(out["grant_types"]); string(g) != `["authorization_code","refresh_token"]` {
		t.Errorf("registered grant_types %s", g)
	}
	if st, _ := reg(`{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["client_credentials"]}`); st != 400 {
		t.Errorf("no supported grant type: %d", st)
	}
}
