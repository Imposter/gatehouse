package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Imposter/gatehouse/internal/store"
)

// ---- a fake plain OAuth 2.0 provider (GitHub-like, or generic) -----------------------------

type fakeOAuth2 struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	codes     map[string]fakeOAuth2Code
	userDoc   any             // what the user info endpoint returns
	emails    []providerEmail // the emails endpoint (GitHub's /user/emails)
	auth      string          // how the client must authenticate: basic | post | none
	tokenErr  bool            // the token endpoint refuses every code
	authorize url.Values      // the last authorization request
}

type fakeOAuth2Code struct{ challenge, redirect string }

// githubUser is the part of GitHub's /user response Gatehouse reads.
type githubUser struct {
	ID        int64  `json:"id,omitempty"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	AvatarURL string `json:"avatar_url"`
	Email     string `json:"email"` // the public profile email: never used
}

// genericUser nests the profile under "data", as X does.
type genericUser struct {
	Data struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Username string `json:"username"`
		Mail     string `json:"mail"`
		Verified any    `json:"mail_verified"`
	} `json:"data"`
}

func newFakeOAuth2(t *testing.T) *fakeOAuth2 {
	f := &fakeOAuth2{t: t, codes: map[string]fakeOAuth2Code{}, auth: "basic"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.authorize = q
		code := store.NewSecret()
		f.codes[code] = fakeOAuth2Code{challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
		u, _ := url.Parse(q.Get("redirect_uri"))
		u.RawQuery = url.Values{"state": {q.Get("state")}, "code": {code}}.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		c, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		user, pass, basic := r.BasicAuth()
		switch f.auth {
		case "basic":
			ok = ok && basic && user == "gh-client" && pass == "gh-secret" && r.PostForm.Get("client_secret") == ""
		case "post":
			ok = ok && !basic && r.PostForm.Get("client_id") == "gh-client" && r.PostForm.Get("client_secret") == "gh-secret"
		case "none":
			ok = ok && !basic && r.PostForm.Get("client_id") == "gh-client" && r.PostForm.Get("client_secret") == ""
		}
		if c.challenge != "" {
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			ok = ok && base64.RawURLEncoding.EncodeToString(sum[:]) == c.challenge
		}
		w.Header().Set("Content-Type", "application/json")
		if !ok || f.tokenErr || r.PostForm.Get("redirect_uri") != c.redirect {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(oauthError{Error: "invalid_grant"})
			return
		}
		json.NewEncoder(w).Encode(tokenResponse{AccessToken: "provider-at", TokenType: "bearer"})
	})
	bearer := func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer provider-at" }
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		if !bearer(r) {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(f.userDoc)
	})
	mux.HandleFunc("GET /user/emails", func(w http.ResponseWriter, r *http.Request) {
		if !bearer(r) {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(f.emails)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// githubEnv is Gatehouse with a "gh" upstream using the github preset, pointed at the fake.
func githubEnv(t *testing.T) (*env, *fakeOAuth2) {
	f := newFakeOAuth2(t)
	f.userDoc = githubUser{ID: 9007199254740993, Login: "octo", Name: "Octo Cat", AvatarURL: "https://avatars.example.com/u/1", Email: "public@example.com"}
	f.emails = []providerEmail{
		{Email: "old@example.com", Primary: false, Verified: true},
		{Email: "Octo@Example.com", Primary: true, Verified: true},
	}
	e := newEnv(t, fmt.Sprintf(`upstreams+:
  - id: gh
    preset: github
    client_id: gh-client
    client_secret: gh-secret
    authorization_endpoint: %[1]s/authorize
    token_endpoint: %[1]s/token
    userinfo_endpoint: %[1]s/user
    emails_endpoint: %[1]s/user/emails
`, f.srv.URL))
	return e, f
}

// signInWith starts an authorization request and signs in with the given upstream; it
// returns where the browser ends up (the client's redirect, or a UI page).
func (b *browser) signInWith(a *authReq, upstream string, providers ...*fakeOAuth2) *url.URL {
	b.e.t.Helper()
	at := b.follow(b.e.authorizeURL(a))
	if at.Path != "/ui/login" {
		b.e.t.Fatalf("expected the login page, got %s", at)
	}
	u := b.e.issuer + "/login/" + upstream + "?" + url.Values{"interaction": {at.Query().Get("i")}}.Encode()
	for range 20 {
		res := b.get(u)
		if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
			b.e.t.Fatalf("GET %s: status %d, want a redirect", u, res.StatusCode)
		}
		next, _ := res.Request.URL.Parse(res.Header.Get("Location"))
		ours := strings.HasPrefix(next.String(), b.e.issuer) && !strings.HasPrefix(next.String(), b.e.issuer+"/ui/")
		for _, p := range providers {
			ours = ours || strings.HasPrefix(next.String(), p.srv.URL)
		}
		if !ours {
			return next
		}
		u = next.String()
	}
	b.e.t.Fatal("too many redirects")
	return nil
}

func TestOAuth2UpstreamGitHub(t *testing.T) {
	t.Parallel()
	e, f := githubEnv(t)
	b := e.browser()
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email profile", nonce: "n1"}
	code := e.codeFrom(b.signInWith(a, "gh", f), a)

	q := f.authorize
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") != "" || q.Get("prompt") != "" {
		t.Errorf("authorization request %v: want PKCE, no nonce or prompt", q)
	}
	if q.Get("scope") != "read:user user:email" || q.Get("redirect_uri") != e.issuer+"/callback/gh" || q.Get("client_id") != "gh-client" {
		t.Errorf("authorization request %v", q)
	}
	st, tok := e.redeemCode(a, code)
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	id := idtClaims(t, tok.IDToken)
	if id.Email != "octo@example.com" || id.EmailVerified == nil || !*id.EmailVerified || id.Name != "Octo Cat" {
		t.Errorf("id token %+v: want the primary verified address, lowercased", id)
	}
	ids, err := e.store.Identities(e.ctx(), id.Subject)
	if err != nil || len(ids) != 1 || ids[0].Upstream != "gh" || ids[0].UpstreamSub != "9007199254740993" {
		t.Fatalf("identities %+v %v: want the exact numeric GitHub id", ids, err)
	}
	u, _ := e.store.User(e.ctx(), id.Subject)
	if u.Picture != "https://avatars.example.com/u/1" {
		t.Errorf("picture %q", u.Picture)
	}

	// Signing in again (another browser) finds the same account by the id, even with a
	// new login name.
	f.mu.Lock()
	f.userDoc = githubUser{ID: 9007199254740993, Login: "renamed"}
	f.mu.Unlock()
	b2 := e.browser()
	a2 := &authReq{clientID: "web", redirect: webRedirect, scope: "openid profile"}
	_, tok2 := e.redeemCode(a2, e.codeFrom(b2.signInWith(a2, "gh", f), a2))
	if got := idtClaims(t, tok2.IDToken); got.Subject != id.Subject || got.Name != "renamed" {
		t.Errorf("second sign-in %+v: want the same user, named by login when there is no name", got)
	}
}

// Only a primary, verified address counts: the public profile email and verified
// secondary addresses never do.
func TestOAuth2UpstreamUnverifiedEmail(t *testing.T) {
	t.Parallel()
	e, f := githubEnv(t)
	f.emails = []providerEmail{
		{Email: "victim@example.com", Primary: true, Verified: false},
		{Email: "other@example.com", Primary: false, Verified: true},
	}
	b := e.browser()
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email profile"}
	_, tok := e.redeemCode(a, e.codeFrom(b.signInWith(a, "gh", f), a))
	id := idtClaims(t, tok.IDToken)
	if id.Email != "" || id.EmailVerified != nil && *id.EmailVerified {
		t.Errorf("id token %+v: an unverified address must not be used", id)
	}
	u, _ := e.store.User(e.ctx(), id.Subject)
	if u.Email != "" || u.EmailVerified {
		t.Errorf("user %+v", u)
	}
}

func TestOAuth2UpstreamFailures(t *testing.T) {
	t.Parallel()
	a := func() *authReq { return &authReq{clientID: "web", redirect: webRedirect, scope: "openid"} }
	failed := func(t *testing.T, at *url.URL, want string) {
		t.Helper()
		if at.Path != "/ui/error" || at.Query().Get("code") != want {
			t.Errorf("ended at %s, want the %s error page", at, want)
		}
	}

	t.Run("missing id", func(t *testing.T) {
		t.Parallel()
		e, f := githubEnv(t)
		f.userDoc = githubUser{Login: "octo", Name: "No ID"}
		failed(t, e.browser().signInWith(a(), "gh", f), "login_failed")
	})
	t.Run("non-integer id", func(t *testing.T) {
		t.Parallel()
		e, f := githubEnv(t)
		f.userDoc = json.RawMessage(`{"id": 1.5, "login": "octo"}`)
		failed(t, e.browser().signInWith(a(), "gh", f), "login_failed")
	})
	t.Run("token endpoint error", func(t *testing.T) {
		t.Parallel()
		e, f := githubEnv(t)
		f.tokenErr = true
		failed(t, e.browser().signInWith(a(), "gh", f), "login_failed")
	})
	t.Run("user info empty", func(t *testing.T) {
		t.Parallel()
		e, f := githubEnv(t)
		f.mu.Lock()
		f.userDoc = nil
		f.mu.Unlock()
		failed(t, e.browser().signInWith(a(), "gh", f), "login_failed")
	})
	t.Run("state mismatch", func(t *testing.T) {
		t.Parallel()
		e, f := githubEnv(t)
		b := e.browser()
		at := b.follow(e.authorizeURL(a()))
		res := b.get(e.issuer + "/login/gh?" + url.Values{"interaction": {at.Query().Get("i")}}.Encode())
		to, _ := url.Parse(res.Header.Get("Location"))
		if !strings.HasPrefix(to.String(), f.srv.URL+"/authorize") {
			t.Fatalf("login went to %s", to)
		}
		// The provider's answer comes back with another state: not this sign-in's.
		res = b.get(f.srv.URL + "/authorize?" + url.Values{"redirect_uri": {e.issuer + "/callback/gh"}, "state": {"forged"}}.Encode())
		back, _ := url.Parse(res.Header.Get("Location"))
		res = b.get(back.String())
		end, _ := res.Request.URL.Parse(res.Header.Get("Location"))
		failed(t, end, "expired")
		// Nor does the right state at another upstream's callback count.
		res = b.get(e.issuer + "/callback/test?" + url.Values{"state": {to.Query().Get("state")}, "code": {"x"}}.Encode())
		end, _ = res.Request.URL.Parse(res.Header.Get("Location"))
		failed(t, end, "expired")
	})
}

// A generic oauth2 upstream: nested fields, client_secret_post, an email_verified field,
// and PKCE turned off for a provider without it.
func TestOAuth2UpstreamGeneric(t *testing.T) {
	t.Parallel()
	f := newFakeOAuth2(t)
	f.auth = "post"
	var doc genericUser
	doc.Data.ID, doc.Data.Name, doc.Data.Username, doc.Data.Mail, doc.Data.Verified = "u-42", "", "gen", "gen@example.com", "true"
	f.userDoc = doc
	e := newEnv(t, fmt.Sprintf(`upstreams+:
  - id: gen
    name: Generic
    type: oauth2
    client_id: gh-client
    client_secret: gh-secret
    authorization_endpoint: %[1]s/authorize
    token_endpoint: %[1]s/token
    userinfo_endpoint: %[1]s/user
    token_endpoint_auth_method: client_secret_post
    pkce: false
    scopes: [profile]
    claims: {sub: data.id, email: data.mail, email_verified: data.mail_verified, name: data.name, preferred_username: data.username}
`, f.srv.URL))
	b := e.browser()
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email profile"}
	_, tok := e.redeemCode(a, e.codeFrom(b.signInWith(a, "gen", f), a))
	if f.authorize.Get("code_challenge") != "" {
		t.Error("pkce: false still sent a challenge")
	}
	id := idtClaims(t, tok.IDToken)
	if id.Email != "gen@example.com" || id.Name != "gen" {
		t.Errorf("id token %+v", id)
	}

	// The same field saying false (or anything but true) leaves the email out.
	doc.Data.ID, doc.Data.Mail, doc.Data.Verified = "u-43", "someone@example.com", 1
	f.mu.Lock()
	f.userDoc = doc
	f.mu.Unlock()
	a2 := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email"}
	_, tok = e.redeemCode(a2, e.codeFrom(e.browser().signInWith(a2, "gen", f), a2))
	if id := idtClaims(t, tok.IDToken); id.Email != "" {
		t.Errorf("unverified email used: %+v", id)
	}
}

// A public client (token_endpoint_auth_method: none) authenticates with PKCE alone.
func TestOAuth2UpstreamPublicClient(t *testing.T) {
	t.Parallel()
	f := newFakeOAuth2(t)
	f.auth = "none"
	f.userDoc = githubUser{ID: 7, Login: "pub"}
	e := newEnv(t, fmt.Sprintf(`upstreams+:
  - id: pub
    type: oauth2
    client_id: gh-client
    token_endpoint_auth_method: none
    authorization_endpoint: %[1]s/authorize
    token_endpoint: %[1]s/token
    userinfo_endpoint: %[1]s/user
    claims: {sub: id, preferred_username: login}
`, f.srv.URL))
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
	e.codeFrom(e.browser().signInWith(a, "pub", f), a)
}

func TestUserinfoDoc(t *testing.T) {
	var d userinfoDoc
	dec := json.NewDecoder(strings.NewReader(`{"id": 12345678901234567890, "s": " x ", "n": {"a": {"b": "deep"}}, "t": true, "f": "false", "neg": -3, "e": 1e3}`))
	dec.UseNumber()
	if err := dec.Decode(&d.v); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"id": "12345678901234567890", "neg": "-3", "s": "x"} {
		if got, ok := d.id(path); !ok || got != want {
			t.Errorf("id(%s) = %q %v", path, got, ok)
		}
	}
	for _, path := range []string{"e", "t", "n", "missing", "n.a"} {
		if got, ok := d.id(path); ok {
			t.Errorf("id(%s) = %q, want none", path, got)
		}
	}
	if d.str("n.a.b") != "deep" || d.str("n.a.b.c") != "" || d.str("id") != "" {
		t.Error("str")
	}
	if !d.boolean("t") || d.boolean("f") || d.boolean("s") || d.boolean("missing") {
		t.Error("boolean")
	}
	if discordAvatar("1", "a_0123456789abcdef0123456789abcdef") == "" || discordAvatar("1", "../x") != "" {
		t.Error("discordAvatar")
	}
}

// The provider's endpoints can't redirect the code, the secret or the access token to
// plain http.
func TestOAuth2UpstreamRedirectPolicy(t *testing.T) {
	t.Parallel()
	e, _ := githubEnv(t)
	up, err := e.gh.upstream(e.ctx(), "gh")
	if err != nil {
		t.Fatal(err)
	}
	for target, ok := range map[string]bool{"https://api.example.com/x": true, "http://127.0.0.1:9/x": true, "http://api.example.com/x": false} {
		req, _ := http.NewRequest("GET", target, nil)
		if err := up.http.CheckRedirect(req, nil); (err == nil) != ok {
			t.Errorf("redirect to %s: %v", target, err)
		}
	}
}
