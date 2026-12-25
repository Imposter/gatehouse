package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/store"
)

// ---- a fake Sign in with Apple -------------------------------------------------------------
//
// It follows Apple's documentation: response_mode=form_post whenever a scope is asked for,
// the user field at the first sign-in only (and again after a revocation), a client secret
// checked as Apple checks it, codes that work once.

const (
	appleTeam     = "TEAM123456"
	appleKeyID    = "KEY1234567"
	appleServices = "com.example.web"
	appleRelay    = "x7y8@privaterelay.appleid.com"
)

// appleYAML is an upstream of type apple. {apple_key} is the fake's .p8 key.
const appleYAML = `upstreams+:
  - {id: apple, type: apple, client_id: ` + appleServices + `, apple: {team_id: ` + appleTeam + `, key_id: ` + appleKeyID + `, private_key: "{apple_key}"}}
`

type fakeApple struct {
	t   *testing.T
	srv *httptest.Server
	key *ecdsa.PrivateKey // the developer's key

	mu            sync.Mutex
	sub, email    string
	emailVerified any
	private       any
	nonce         string // answered in place of the request's, when set
	cancel        bool
	known         map[string]bool // people who have authorized the app
	codes         map[string]appleGrant
	tokens        map[string]string // refresh token -> sub
	revoked       []string
	revokeStatus  int // answered by /auth/revoke, when set
	revokeError   string
}

type appleGrant struct{ nonce, redirect, sub string }

// appleIDClaims are Apple's ID token claims.
type appleIDClaims struct {
	jwt.Claims
	Nonce          string `json:"nonce,omitempty"`
	Email          string `json:"email,omitempty"`
	EmailVerified  any    `json:"email_verified,omitempty"`
	IsPrivateEmail any    `json:"is_private_email,omitempty"`
}

func newFakeApple(t *testing.T) *fakeApple {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeApple{t: t, key: key, sub: "001234.abcdef.0987", email: appleRelay, emailVerified: "true", private: "true",
		known: map[string]bool{}, codes: map[string]appleGrant{}, tokens: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &testKey.PublicKey, KeyID: "apple1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /auth/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		g, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		switch {
		case !f.clientOK(r.PostForm):
			f.refuse(w, "invalid_client")
			return
		case !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != g.redirect:
			f.refuse(w, "invalid_grant")
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: testKey, KeyID: "apple1"}}, nil)
		now := time.Now()
		idt, _ := jwt.Signed(signer).Claims(appleIDClaims{
			Claims: jwt.Claims{Issuer: f.srv.URL, Subject: g.sub, Audience: jwt.Audience{appleServices}, IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour))},
			Nonce:  g.nonce, Email: f.email, EmailVerified: f.emailVerified, IsPrivateEmail: f.private,
		}).Serialize()
		rt := "apple-rt-" + store.NewID()
		f.tokens[rt] = g.sub
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenResponse{AccessToken: "apple-at", TokenType: "Bearer", ExpiresIn: 3600, RefreshToken: rt, IDToken: idt})
	})
	mux.HandleFunc("POST /auth/revoke", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.revokeStatus != 0 {
			w.WriteHeader(f.revokeStatus)
			json.NewEncoder(w).Encode(oauthError{Error: f.revokeError})
			return
		}
		if !f.clientOK(r.PostForm) || r.PostForm.Get("token_type_hint") != "refresh_token" {
			f.refuse(w, "invalid_client")
			return
		}
		rt := r.PostForm.Get("token")
		delete(f.known, f.tokens[rt])
		f.revoked = append(f.revoked, rt)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// url is where the fake is ("" for none: Gatehouse then keeps Apple's own address).
func (f *fakeApple) url() string {
	if f == nil {
		return ""
	}
	return f.srv.URL
}

// p8 is the developer's key as an environment variable might hold it: on one line.
func (f *fakeApple) p8() string {
	der, _ := x509.MarshalPKCS8PrivateKey(f.key)
	return strings.ReplaceAll(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "\n", " ")
}

func (f *fakeApple) refuse(w http.ResponseWriter, code string) {
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(oauthError{Error: code})
}

// clientOK checks the client secret by Apple's rules, and that Gatehouse's is short-lived.
func (f *fakeApple) clientOK(form url.Values) bool {
	tok, err := jwt.ParseSigned(form.Get("client_secret"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || tok.Headers[0].KeyID != appleKeyID {
		return false
	}
	var c jwt.Claims
	if tok.Claims(&f.key.PublicKey, &c) != nil || c.Validate(jwt.Expected{Issuer: appleTeam, Subject: appleServices, AnyAudience: jwt.Audience{f.srv.URL}, Time: time.Now()}) != nil {
		return false
	}
	return form.Get("client_id") == appleServices && c.Expiry.Time().Sub(c.IssuedAt.Time()) <= 10*time.Minute
}

func (f *fakeApple) set(change func(*fakeApple)) { f.mu.Lock(); change(f); f.mu.Unlock() }

// authorize signs the person in at Apple's page and returns the form it has the browser
// post, and where to.
func (f *fakeApple) authorize(raw string) (action string, form url.Values) {
	f.t.Helper()
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, f.srv.URL+"/auth/authorize?") {
		f.t.Fatalf("not Apple's authorize page: %s", raw)
	}
	q := u.Query()
	if q.Get("response_mode") != "form_post" || q.Get("response_type") != "code" || q.Get("client_id") != appleServices ||
		q.Get("scope") != "name email" || !strings.Contains(raw, "scope=name%20email") || q.Get("nonce") == "" || q.Get("state") == "" {
		f.t.Fatalf("authorization request: %s", raw)
	}
	for k := range q {
		if !slices.Contains([]string{"client_id", "nonce", "redirect_uri", "response_mode", "response_type", "scope", "state"}, k) {
			f.t.Errorf("%s isn't a parameter Apple documents", k)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	form = url.Values{"state": {q.Get("state")}}
	if f.cancel {
		form.Set("error", "user_cancelled_authorize")
		return q.Get("redirect_uri"), form
	}
	nonce := q.Get("nonce")
	if f.nonce != "" {
		nonce = f.nonce
	}
	code := store.NewSecret()
	f.codes[code] = appleGrant{nonce: nonce, redirect: q.Get("redirect_uri"), sub: f.sub}
	form.Set("code", code)
	if !f.known[f.sub] {
		f.known[f.sub] = true
		form.Set("user", `{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"spoofed@example.com"}`)
	}
	return q.Get("redirect_uri"), form
}

// ---- the browser's side --------------------------------------------------------------------

// crossPost posts a form as a page on another site would have the browser do: without the
// SameSite=Lax cookies. It returns where the answer sends the browser.
func (b *browser) crossPost(action string, form url.Values) *url.URL {
	b.e.t.Helper()
	c := &http.Client{CheckRedirect: b.c.CheckRedirect}
	res, err := c.PostForm(action, form)
	if err != nil {
		b.e.t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		b.e.t.Fatalf("POST %s: %d", action, res.StatusCode)
	}
	if n := len(res.Cookies()); n != 0 {
		b.e.t.Errorf("the cross-site POST set %d cookies", n)
	}
	next, _ := res.Request.URL.Parse(res.Header.Get("Location"))
	return next
}

// toApple starts a sign-in with Apple for the interaction and returns what Apple posts back.
func (b *browser) toApple(id string) (action string, form url.Values) {
	b.e.t.Helper()
	_, ix := b.interaction(id)
	i := slices.IndexFunc(ix.Providers, func(p apiProvider) bool { return p.ID == "apple" })
	if i < 0 || ix.Providers[i].Name != "Apple" {
		b.e.t.Fatalf("providers: %+v", ix.Providers)
	}
	return b.e.apple.authorize(b.get(ix.Providers[i].LoginURL).Header.Get("Location"))
}

// appleSignIn signs in with Apple for an app and returns the tokens.
func (b *browser) appleSignIn() tokenReply {
	b.e.t.Helper()
	a := webReq()
	id, _ := b.loginPage(a)
	action, form := b.toApple(id)
	u := b.follow(b.crossPost(action, form).String())
	st, tok := b.e.redeemCode(a, b.e.codeFrom(u, a))
	if st != 200 {
		b.e.t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

func appleEnv(t *testing.T, extra string) *env {
	t.Helper()
	return newEnv(t, appleYAML, accountsYAML+extra)
}

func (e *env) errorCode(u *url.URL) string {
	e.t.Helper()
	if u.Path != "/ui/error" {
		e.t.Fatalf("expected the error page, got %s", u)
	}
	return u.Query().Get("code")
}

// ---- tests ---------------------------------------------------------------------------------

func TestAppleSignIn(t *testing.T) {
	t.Parallel()
	e := appleEnv(t, "")
	b := e.browser()
	sub := idtClaims(t, b.appleSignIn().IDToken).Subject
	p := account(t, b).Profile
	if p.Name != "Ada Lovelace" || p.Email != appleRelay || !p.EmailVerified {
		t.Errorf("profile %+v", p)
	}
	// The next time Apple sends no name: it stays. The address may change; the account is
	// the sub's.
	e.apple.set(func(f *fakeApple) { f.email, f.emailVerified, f.private = "ada@example.com", true, false })
	b2 := e.browser()
	if s := idtClaims(t, b2.appleSignIn().IDToken).Subject; s != sub {
		t.Errorf("second sign-in reached %s, not %s", s, sub)
	}
	if p := account(t, b2).Profile; p.Name != "Ada Lovelace" || p.Email != "ada@example.com" {
		t.Errorf("profile after the second sign-in: %+v", p)
	}
	// Another person with the same address is another account.
	e.apple.set(func(f *fakeApple) { f.sub = "009999.other.1111" })
	if s := idtClaims(t, e.browser().appleSignIn().IDToken).Subject; s == sub {
		t.Error("matched by address")
	}
}

// email_verified and is_private_email come as a string or a boolean.
func TestAppleClaimTypes(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		verified, private any
		email             string
	}{
		"strings":           {"true", "true", appleRelay},
		"booleans":          {true, false, appleRelay},
		"unverified string": {"false", "false", ""},
		"unverified":        {false, true, ""},
		"absent":            {nil, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := appleEnv(t, "")
			e.apple.set(func(f *fakeApple) { f.emailVerified, f.private = c.verified, c.private })
			b := e.browser()
			b.appleSignIn()
			if p := account(t, b).Profile; p.Email != c.email || p.EmailVerified != (c.email != "") {
				t.Errorf("profile %+v", p)
			}
		})
	}
	got := string(appleClaims([]byte(`{"email_verified":"true","is_private_email":"false","sub":"true"}`)))
	if got != `{"email_verified":true,"is_private_email":false,"sub":"true"}` {
		t.Errorf("claims %s", got)
	}
}

// The answer is acted on only in the browser that started the sign-in, once, for the state
// and nonce of that sign-in.
func TestAppleCallbackBinding(t *testing.T) {
	t.Parallel()
	e := appleEnv(t, "")

	// Login CSRF: the attacker's answer, posted from the victim's browser.
	attacker, victim := e.browser(), e.browser()
	aid, _ := attacker.loginPage(webReq())
	action, form := attacker.toApple(aid)
	victim.loginPage(webReq())
	next := victim.crossPost(action, form)
	if code := e.errorCode(victim.follow(next.String())); code != "wrong_browser" {
		t.Errorf("the attacker's answer in the victim's browser: %s", code)
	}
	if st, _ := victim.account(); st != 401 {
		t.Error("the victim is signed in")
	}
	// The token was spent on that: the URL doesn't work in the right browser either.
	if code := e.errorCode(attacker.follow(next.String())); code != "expired" {
		t.Errorf("continue URL used twice: %s", code)
	}

	// Someone else's code with the victim's state: the nonce isn't this sign-in's.
	vid, _ := victim.loginPage(webReq())
	_, vform := victim.toApple(vid)
	aid, _ = attacker.loginPage(webReq())
	_, aform := attacker.toApple(aid)
	vform.Set("code", aform.Get("code"))
	if code := e.errorCode(victim.follow(victim.crossPost(action, vform).String())); code != "login_failed" {
		t.Errorf("an injected code: %s", code)
	}

	b := e.browser()
	id, _ := b.loginPage(webReq())
	_, form = b.toApple(id)
	for name, change := range map[string]func(url.Values){
		"unknown state":  func(v url.Values) { v.Set("state", store.NewSecret()) },
		"no state":       func(v url.Values) { v.Del("state") },
		"repeated state": func(v url.Values) { v.Add("state", v.Get("state")) },
	} {
		v := url.Values{}
		for k, x := range form {
			v[k] = slices.Clone(x)
		}
		change(v)
		if code := e.errorCode(b.crossPost(action, v)); code != "expired" {
			t.Errorf("%s: %s", name, code)
		}
	}
	// The answer in a GET isn't Apple's, even in the right browser.
	if code := e.errorCode(b.follow(action + "?" + form.Encode())); code != "login_failed" {
		t.Errorf("a GET callback: %s", code)
	}
	// Other providers' callbacks take no POST.
	res, err := http.PostForm(e.issuer+"/callback/test", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("POST to another provider's callback: %d", res.StatusCode)
	}
	// And the right one still works after all that.
	if u := b.follow(b.crossPost(action, form).String()); u.Query().Get("code") == "" {
		t.Errorf("the real answer: %s", u)
	}

	e.apple.set(func(f *fakeApple) { f.nonce = "another" })
	b = e.browser()
	id, _ = b.loginPage(webReq())
	_, form = b.toApple(id)
	if code := e.errorCode(b.follow(b.crossPost(action, form).String())); code != "login_failed" {
		t.Errorf("wrong nonce: %s", code)
	}
}

func TestAppleCancelled(t *testing.T) {
	t.Parallel()
	e := appleEnv(t, "")
	e.apple.set(func(f *fakeApple) { f.cancel = true })
	b := e.browser()
	id, _ := b.loginPage(webReq())
	u := b.follow(b.crossPost(b.toApple(id)).String())
	if !strings.HasPrefix(u.String(), webRedirect) || u.Query().Get("error") != "access_denied" {
		t.Errorf("cancelled: %s", u)
	}
}

func TestAppleName(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`{"name":{"firstName":"Ada","lastName":"Lovelace"}}`:   "Ada Lovelace",
		`{"name":{"firstName":" Ada\n\u0000 ","lastName":""}}`: "Ada",
		`{"name":{"firstName":"<b>x</b>"}}`:                    "<b>x</b>", // shown as text, like any name
		`{"email":"a@example.com"}`:                            "",
		`not json`:                                             "",
		``:                                                     "",
		`{"name":{"firstName":"` + strings.Repeat("a", 200) + `"}}`: "",
	} {
		if got := appleName(in); got != want {
			t.Errorf("%.60s: %q, want %q", in, got, want)
		}
	}
}

// revocations runs the worker's round and returns the tokens Apple was asked to revoke.
func (e *env) revocations() []string {
	e.t.Helper()
	if _, err := e.gh.revokeRound(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	e.apple.mu.Lock()
	defer e.apple.mu.Unlock()
	return slices.Clone(e.apple.revoked)
}

func TestAppleRevocation(t *testing.T) {
	t.Parallel()
	e := appleEnv(t, "")
	queued := func() int { return countRows(t, e, `SELECT COUNT(*) FROM upstream_revocations`) }

	// The person deletes their account.
	b := e.browser()
	b.appleSignIn()
	if n := countRows(t, e, `SELECT COUNT(*) FROM identities WHERE token IS NOT NULL`); n != 1 {
		t.Fatalf("%d tokens kept", n)
	}
	var kept []byte
	if err := e.store.DB().Raw(`SELECT token FROM identities WHERE token IS NOT NULL`).Row().Scan(&kept); err != nil || strings.Contains(string(kept), "apple-rt-") {
		t.Errorf("the token is kept in the clear (%v)", err)
	}
	if st, out := b.call("DELETE", "/api/v1/account", account(t, b).CSRF, map[string]any{"confirm": "delete"}); st != 200 {
		t.Fatalf("deletion: %d %v", st, out)
	}
	// Apple can't be reached at first: it is tried again.
	e.apple.set(func(f *fakeApple) { f.revokeStatus = http.StatusServiceUnavailable })
	if n := len(e.revocations()); n != 0 || queued() != 1 {
		t.Errorf("after a failure: %d revoked, %d queued", n, queued())
	}
	e.apple.set(func(f *fakeApple) { f.revokeStatus = 0 })
	if n := len(e.revocations()); n != 0 {
		t.Error("tried again at once")
	}
	execDB(t, e, `UPDATE upstream_revocations SET next_at = 0`)
	if n := len(e.revocations()); n != 1 || queued() != 0 || e.auditCount("upstream_token_revoked", "") != 1 {
		t.Errorf("%d revoked, %d queued", n, queued())
	}

	// Signing up again after that, Apple gives the name again. An admin deletes this one.
	b = e.browser()
	uid := idtClaims(t, b.appleSignIn().IDToken).Subject
	if name := account(t, b).Profile.Name; name != "Ada Lovelace" {
		t.Errorf("name after signing up again: %q", name)
	}
	if st, _ := e.admin("DELETE", "/users/"+uid, nil); st != 204 && st != 200 {
		t.Fatalf("admin deletion: %d", st)
	}
	if n := len(e.revocations()); n != 2 {
		t.Errorf("%d revoked after an admin's deletion", n)
	}

	// Unlinked from an account that goes on.
	b = e.browser()
	b.signup("lin@example.com")
	st, out := b.call("POST", "/api/v1/account/link/apple", account(t, b).CSRF, nil)
	if st != 200 {
		t.Fatalf("link: %d %v", st, out)
	}
	u := b.follow(b.crossPost(e.apple.authorize(b.get(out.Redirect).Header.Get("Location"))).String())
	if u.Query().Get("notice") != "linked" {
		t.Fatalf("link ended at %s", u)
	}
	acc := account(t, b)
	if acc.Profile.Name != "Pat" {
		t.Errorf("linking changed the name to %q", acc.Profile.Name)
	}
	if st, _ := b.call("DELETE", "/api/v1/account/identities/"+acc.Security.Identities[0].ID, acc.CSRF, nil); st != 204 {
		t.Fatalf("unlink: %d", st)
	}
	if n := len(e.revocations()); n != 3 {
		t.Errorf("%d revoked after unlinking", n)
	}

	// A refusal that won't change is given up; a refused client secret is not.
	for code, left := range map[string]int{"invalid_request": 0, "invalid_client": 1} {
		e.apple.set(func(f *fakeApple) { f.revokeStatus, f.revokeError = http.StatusBadRequest, code })
		uid := idtClaims(t, e.browser().appleSignIn().IDToken).Subject
		if err := e.store.DeleteUser(e.ctx(), uid); err != nil {
			t.Fatal(err)
		}
		e.revocations()
		if n := queued(); n != left {
			t.Errorf("%s: %d queued, want %d", code, n, left)
		}
		execDB(t, e, `DELETE FROM upstream_revocations`)
	}
}
