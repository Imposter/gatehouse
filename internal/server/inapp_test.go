package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/otp"
)

// In-app sign-in: the authorization challenge endpoint (inapp.go).

const (
	appRedirect = "com.example.app:/cb"
	androidKey  = "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// inAppClients: "app" may sign people in on its own screens, "app2" too, and "plain" is as
// first party as they are but may not.
func inAppClients(extra string) string {
	return "clients+:\n" + `
  - client_id: app
    name: App
    redirect_uris: ["` + appRedirect + `"]
    access: {any_user: true}
    first_party: true
    in_app_sign_in: true
` + extra + `
  - {client_id: app2, redirect_uris: ["` + appRedirect + `"], access: {any_user: true}, first_party: true, in_app_sign_in: true}
  - {client_id: plain, redirect_uris: ["` + appRedirect + `"], access: {any_user: true}, first_party: true}
`
}

// nativeApp is an app on a device: its key, and the sign-in it has under way.
type nativeApp struct {
	e        *env
	id       string
	key      *dpopKey
	verifier string
	session  string
	hdr      http.Header // sent with every request besides the proof
}

func (e *env) app() *nativeApp {
	return &nativeApp{e: e, id: "app", key: newDPoPKey(e.t), hdr: http.Header{}}
}

type challengeReply struct {
	challengeCode
	challengeError
	raw    reply
	header http.Header
}

// post sends a challenge request with a proof (none when proof is "-").
func (a *nativeApp) post(form url.Values, proof string) (int, challengeReply) {
	a.e.t.Helper()
	req, _ := http.NewRequest("POST", a.e.issuer+authorizeChallengePath, strings.NewReader(form.Encode()))
	maps.Copy(req.Header, a.hdr)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if proof == "" {
		proof = a.key.proof(a.e.t, "POST", a.e.issuer+authorizeChallengePath, nil)
	}
	if proof != "-" {
		req.Header.Set("DPoP", proof)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		a.e.t.Fatal(err)
	}
	if len(res.Cookies()) > 0 || res.Header.Get("Access-Control-Allow-Origin") != "" {
		a.e.t.Errorf("cookies %v, CORS %q", res.Cookies(), res.Header.Get("Access-Control-Allow-Origin"))
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		a.e.t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
	out := challengeReply{header: res.Header}
	out.raw = readReply(a.e.t, res)
	out.raw.into(&out)
	if out.AuthSession != "" {
		a.session = out.AuthSession
	}
	return res.StatusCode, out
}

func fields(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// request is the first request's form: an authorization request, plus kv.
func (a *nativeApp) request(kv ...string) url.Values {
	var challenge string
	a.verifier, challenge = pkce()
	v := fields("client_id", a.id, "response_type", "code", "scope", "openid email", "code_challenge", challenge, "code_challenge_method", "S256")
	for k, x := range fields(kv...) {
		if x[0] == "" {
			delete(v, k)
			continue
		}
		v[k] = x
	}
	return v
}

func (a *nativeApp) start(kv ...string) (int, challengeReply) {
	a.e.t.Helper()
	return a.post(a.request(kv...), "")
}

// next sends a follow-up request in the sign-in under way.
func (a *nativeApp) next(kv ...string) (int, challengeReply) {
	a.e.t.Helper()
	return a.post(fields(append([]string{"auth_session", a.session}, kv...)...), "")
}

func (a *nativeApp) password(email, pw string) (int, challengeReply) {
	a.e.t.Helper()
	return a.next("auth_method", "password", "username", email, "password", pw)
}

// redeem exchanges the code with the app's key.
func (a *nativeApp) redeem(code string, kv ...string) (int, oauthResp) {
	a.e.t.Helper()
	form := fields(append([]string{"grant_type", "authorization_code", "client_id", a.id, "code", code, "code_verifier", a.verifier}, kv...)...)
	st, out, _ := a.e.call("POST", "/token", form, "", "", dpopHdr(a.key.proof(a.e.t, "POST", a.e.issuer+"/token", nil)))
	return st, out
}

func (a *nativeApp) refresh(rt string) (int, oauthResp) {
	a.e.t.Helper()
	st, out, _ := a.e.call("POST", "/token", fields("grant_type", "refresh_token", "client_id", a.id, "refresh_token", rt), "", "", dpopHdr(a.key.proof(a.e.t, "POST", a.e.issuer+"/token", nil)))
	return st, out
}

// tokens redeems a finished sign-in's code.
func (a *nativeApp) tokens(st int, out challengeReply) oauthResp {
	a.e.t.Helper()
	if st != 200 || out.Code == "" {
		a.e.t.Fatalf("no code: %d %v", st, out.raw)
	}
	st, tok := a.redeem(out.Code)
	if st != 200 || tok.TokenType != "DPoP" || tok.RefreshToken == "" {
		a.e.t.Fatalf("token: %d %+v", st, tok)
	}
	return tok
}

// wants checks that a reply asks for more: the step, and the reason the last one failed.
func (a *nativeApp) wants(st int, out challengeReply, step, reason string) {
	a.e.t.Helper()
	if st != 403 || out.challengeError.Error != errInsufficientAuthorization || out.AuthSession == "" || out.Step != step || out.Reason != reason || out.Code != "" {
		a.e.t.Fatalf("want %s (%q), got %d %v", step, reason, st, out.raw)
	}
}

func (a *nativeApp) browserNeeded(st int, out challengeReply, reason string) {
	a.e.t.Helper()
	if st != 403 || out.challengeError.Error != errRedirectToWeb || out.Reason != reason || out.Code != "" || out.AuthSession != "" {
		a.e.t.Fatalf("want redirect_to_web (%s), got %d %v", reason, st, out.raw)
	}
}

func (a *nativeApp) fails(st int, out challengeReply, status int, code string) {
	a.e.t.Helper()
	if st != status || out.challengeError.Error != code || out.Code != "" {
		a.e.t.Errorf("want %d %s, got %d %v", status, code, st, out.raw)
	}
}

func TestInAppPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	uid := idtClaims(t, e.browser().signup("eve@example.com").IDToken).Subject
	a := e.app()
	st, out := a.start("nonce", "n-1")
	a.wants(st, out, stepSignIn, "")
	if !slices.Equal(out.Methods, []string{"password"}) {
		t.Errorf("methods %v", out.Methods)
	}
	st, out = a.password("eve@example.com", "wrong wrong wrong")
	a.wants(st, out, stepSignIn, "invalid_credentials")
	st, out = a.password("eve@example.com", strongPW)
	session := a.session
	tok := a.tokens(st, out)

	idc, at := idtClaims(t, tok.IDToken), atClaims(t, tok.AccessToken)
	if idc.Subject != uid || idc.Nonce != "n-1" || !slices.Equal(idc.AMR, []string{"pwd"}) || idc.Email != "eve@example.com" || time.Now().Unix()-idc.AuthTime > 60 {
		t.Errorf("id token %+v", idc)
	}
	if at.Cnf.dpopJKT() != a.key.jkt(t) {
		t.Errorf("access token cnf %+v", at.Cnf)
	}
	// The refresh token is the app's key's only.
	thief := &nativeApp{e: e, id: "app", key: newDPoPKey(t)}
	if st, out := thief.refresh(tok.RefreshToken); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("refresh with another key: %d %+v", st, out)
	}
	if st, tok := a.refresh(tok.RefreshToken); st != 200 {
		t.Errorf("refresh: %d %+v", st, tok)
	}
	// The auth_session ended with the sign-in.
	a.session = session
	st, out = a.password("eve@example.com", strongPW)
	a.fails(st, out, 400, errInvalidSession)

	if ev := e.lastAudit("login", uid); ev == nil || ev.ClientID != "app" || ev.Detail["in_app"] != true || ev.Detail["method"] != "local" {
		t.Errorf("audit %+v", ev)
	}
	// The user sees the app on the account page, and can cut it off.
	b := e.browser()
	b.passwordLogin("eve@example.com", strongPW)
	acc := account(t, b)
	i := slices.IndexFunc(acc.Apps, func(x apiApp) bool { return x.Client.ID == "app" })
	if i < 0 {
		t.Fatalf("apps %+v", acc.Apps)
	}
	if st, _ := b.call("DELETE", "/api/v1/account/grants/"+acc.Apps[i].GrantID, acc.CSRF, nil); st != 204 {
		t.Fatalf("revoke: %d", st)
	}
	if g, err := e.store.Grant(e.ctx(), acc.Apps[i].GrantID); err != nil || g.RevokedAt == nil {
		t.Errorf("grant %+v %v", g, err)
	}
}

// Everything in one request, and what the token endpoint holds the code to.
func TestInAppCodeBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	e.browser().signup("eve@example.com")
	a := e.app()
	oneShot := func(kv ...string) string {
		t.Helper()
		st, out := a.start(append([]string{"auth_method", "password", "username", "eve@example.com", "password", strongPW}, kv...)...)
		if st != 200 {
			t.Fatalf("one request: %d %v", st, out.raw)
		}
		return out.Code
	}
	code := oneShot()
	thief := &nativeApp{e: e, id: "app", key: newDPoPKey(t), verifier: a.verifier}
	if st, out := thief.redeem(code); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("code with another key: %d %+v", st, out)
	}
	if st, out := e.requestToken(fields("grant_type", "authorization_code", "client_id", "app", "code", code, "code_verifier", a.verifier), "", ""); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("code without a proof: %d %+v", st, out)
	}
	wrong := *a
	wrong.verifier, _ = pkce()
	if st, _ := wrong.redeem(code); st != 400 {
		t.Errorf("wrong verifier: %d", st)
	}
	other := *a
	other.id = "app2"
	if st, _ := other.redeem(code); st != 400 {
		t.Errorf("another client: %d", st)
	}
	if st, _ := a.redeem(code); st != 200 {
		t.Errorf("redeem: %d", st)
	}
	if st, _ := a.redeem(code); st != 400 {
		t.Errorf("replayed code: %d", st)
	}
	// With a redirect_uri in the request, the token request names it too (RFC 6749 §4.1.3).
	code = oneShot("redirect_uri", appRedirect)
	if st, _ := a.redeem(code); st != 400 {
		t.Errorf("without the redirect_uri: %d", st)
	}
	if st, _ := a.redeem(code, "redirect_uri", appRedirect); st != 200 {
		t.Errorf("with the redirect_uri: %d", st)
	}
	// A password reset ends a code not redeemed yet.
	code = oneShot()
	fb := e.browser()
	fb.send("/api/v1/password/forgot", map[string]any{"email": "eve@example.com"})
	link := linkToken(t, e.mail.waitFor(t, "eve@example.com", "Reset").Body)
	if st, out := fb.send("/api/v1/password/reset", map[string]any{"token": link, "password": "another long pass phrase"}); st != 200 {
		t.Fatalf("reset %d %v", st, out)
	}
	if st, _ := a.redeem(code); st != 400 {
		t.Errorf("code after a password reset: %d", st)
	}
}

// Only clients the operator opted in, whatever else they are.
func TestInAppOptIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML, "dcr: {enabled: true}\n")
	_, disc := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	if got := as[providerMetadata](disc).AuthorizationChallengeEndpoint; got != e.issuer+"/authorize-challenge" {
		t.Errorf("discovery: %q", got)
	}
	res, err := http.Post(e.issuer+"/register", "application/json", strings.NewReader(`{"client_name":"x","redirect_uris":["http://127.0.0.1/cb"],"token_endpoint_auth_method":"none","in_app_sign_in":true,"first_party":true}`))
	if err != nil {
		t.Fatal(err)
	}
	dcr := as[struct {
		ClientID string `json:"client_id"`
	}](readReply(t, res)).ClientID
	if dcr == "" {
		t.Fatal("not registered")
	}
	for _, id := range []string{"plain", claudeCodeCIMD, dcr} {
		a := e.app()
		a.id = id
		st, out := a.start("resource", resourceURL)
		a.fails(st, out, 400, "unauthorized_client")
	}
	a := e.app()
	a.id = "nobody"
	st, out := a.start()
	a.fails(st, out, 401, "invalid_client")
	a.id = "web" // confidential, and not authenticated
	st, out = a.start()
	a.fails(st, out, 401, "invalid_client")

	off := newEnv(t, accountsYAML)
	if _, disc := fetchJSON(t, off.issuer+"/.well-known/openid-configuration", ""); strings.Contains(disc.String(), "authorization_challenge_endpoint") {
		t.Error("advertised with no client that may use it")
	}
}

func TestInAppRequestChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	a := e.app()
	for name, c := range map[string]struct {
		kv   []string
		code string
	}{
		"no PKCE":               {[]string{"code_challenge", "", "code_challenge_method", ""}, "invalid_request"},
		"plain PKCE":            {[]string{"code_challenge_method", "plain"}, "invalid_request"},
		"no response_type":      {[]string{"response_type", ""}, "unsupported_response_type"},
		"unknown scope":         {[]string{"scope", "openid nope"}, "invalid_scope"},
		"unknown resource":      {[]string{"resource", "https://nope.example.com"}, "invalid_target"},
		"foreign redirect_uri":  {[]string{"redirect_uri", "https://evil.example.com/cb"}, "invalid_request"},
		"prompt=none":           {[]string{"prompt", "none"}, "login_required"},
		"request object":        {[]string{"request", "x.y.z"}, "invalid_request"},
		"another key's request": {[]string{"dpop_jkt", newDPoPKey(t).jkt(t)}, "invalid_dpop_proof"},
	} {
		if st, out := a.start(c.kv...); st != 400 || out.challengeError.Error != c.code {
			t.Errorf("%s: %d %v", name, st, out.raw)
		}
	}
	twice := a.request()
	twice["scope"] = []string{"openid", "email"}
	st, out := a.post(twice, "")
	a.fails(st, out, 400, "invalid_request")

	// Proofs: none, for another URL, used twice.
	st, out = a.post(a.request(), "-")
	a.fails(st, out, 400, "invalid_dpop_proof")
	st, out = a.post(a.request(), a.key.proof(t, "POST", e.issuer+"/token", nil))
	a.fails(st, out, 400, "invalid_dpop_proof")
	proof := a.key.proof(t, "POST", e.issuer+authorizeChallengePath, nil)
	st, out = a.post(a.request(), proof)
	a.wants(st, out, stepSignIn, "")
	st, out = a.post(a.request(), proof)
	a.fails(st, out, 400, "invalid_dpop_proof")

	// Not for pages.
	for _, h := range []string{"Origin", "Sec-Fetch-Site"} {
		p := e.app()
		p.hdr.Set(h, map[string]string{"Origin": e.issuer, "Sec-Fetch-Site": "same-origin"}[h])
		st, out = p.start()
		p.fails(st, out, 403, "invalid_request")
	}
	if st, out, _ := e.call("GET", authorizeChallengePath, nil, "", "", nil); st != 405 {
		t.Errorf("GET: %d %+v", st, out)
	}
	// prompt=consent has no page in the app.
	st, out = a.start("prompt", "consent")
	a.browserNeeded(st, out, "consent")
}

// An auth_session is its app's: another key, client or browser can't use it, and a browser's
// sign-in can't be continued as one.
func TestInAppSessionBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	e.browser().signup("eve@example.com")
	a := e.app()
	a.start()
	good := []string{"auth_method", "password", "username", "eve@example.com", "password", strongPW}

	thief := e.app()
	thief.session = a.session
	st, out := thief.next(good...)
	thief.fails(st, out, 400, errInvalidSession)

	other := *a
	st, out = other.next(append([]string{"client_id", "app2"}, good...)...)
	other.fails(st, out, 400, errInvalidSession)
	st, out = other.next(append([]string{"client_id", "plain"}, good...)...)
	other.fails(st, out, 400, "unauthorized_client")

	// In a browser: not its interaction, whatever cookies it has.
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	if st, _ := b.interaction(a.session); st != 403 {
		t.Errorf("a browser reads the app's sign-in: %d", st)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+a.session+"/password", csrf, map[string]any{"email": "eve@example.com", "password": strongPW}); st != 403 {
		t.Errorf("a browser continues the app's sign-in: %d", st)
	}
	if u := b.follow(e.issuer + "/login/test?interaction=" + a.session); u.Path != "/ui/error" {
		t.Errorf("a provider sign-in for the app's: %s", u)
	}
	if u := b.follow(e.issuer + "/resume?interaction=" + a.session); u.Path != "/ui/error" {
		t.Errorf("resume: %s", u)
	}
	// And the other way round.
	st, out = (&nativeApp{e: e, id: "app", key: a.key, session: id}).next(good...)
	a.fails(st, out, 400, errInvalidSession)

	// The rightful app still can, naming its client or not.
	st, out = a.next(append([]string{"client_id", "app"}, good...)...)
	a.tokens(st, out)
}

// One sign-in can't be used for endless requests.
func TestInAppSessionRequestLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	a := e.app()
	a.start()
	for i := range maxChallengeRequests {
		if st, out := a.next(); st != 403 {
			t.Fatalf("request %d: %d %v", i, st, out.raw)
		}
	}
	st, out := a.next()
	a.fails(st, out, 400, errInvalidSession)
}

func TestInAppSecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	b := e.browser()
	b.signup("eve@example.com")
	secret := b.enableTOTP()
	csrf := account(t, b).CSRF
	_, rc := b.call("POST", "/api/v1/account/recovery-codes", csrf, nil)
	recovery := *as[apiRecoveryCodes](rc).RecoveryCodes

	a := e.app()
	a.start()
	// A second step before the first is no step at all.
	st, out := a.next("auth_method", "totp", "otp", otp.Code(secret, time.Now().Unix()/30+1))
	a.wants(st, out, stepSignIn, "method_unavailable")
	st, out = a.password("eve@example.com", strongPW)
	a.wants(st, out, stepSecondFactor, "")
	if !slices.Contains(out.Methods, "totp") || !slices.Contains(out.Methods, "recovery") {
		t.Errorf("methods %v", out.Methods)
	}
	// The password again doesn't skip it.
	st, out = a.password("eve@example.com", strongPW)
	a.wants(st, out, stepSecondFactor, "method_unavailable")
	st, out = a.next("auth_method", "totp", "otp", "000000")
	a.wants(st, out, stepSecondFactor, "invalid_code")
	st, out = a.next("auth_method", "totp", "otp", otp.Code(secret, time.Now().Unix()/30+1))
	if amr := idtClaims(t, a.tokens(st, out).IDToken).AMR; !slices.Equal(amr, []string{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", amr)
	}

	a = e.app()
	a.start()
	a.password("eve@example.com", strongPW)
	st, out = a.next("auth_method", "recovery", "otp", recovery[0])
	a.tokens(st, out)
	a = e.app()
	a.start()
	a.password("eve@example.com", strongPW)
	st, out = a.next("auth_method", "recovery", "otp", recovery[0])
	a.wants(st, out, stepSecondFactor, "invalid_code") // each works once
	// The account's budget for codes, whatever the session.
	for range 5 {
		_, out = a.next("auth_method", "totp", "otp", "000000")
	}
	if out.Reason != "locked" {
		t.Errorf("after many wrong codes: %v", out.raw)
	}
	fresh := e.app()
	fresh.start()
	fresh.password("eve@example.com", strongPW)
	st, out = fresh.next("auth_method", "recovery", "otp", recovery[1])
	fresh.wants(st, out, stepSecondFactor, "locked")
}

// Guesses in the app and in the browser are the same guesses.
func TestInAppSharesLockout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	for _, who := range []string{"eve@example.com", "bob@example.com"} {
		e.browser().signup(who)
	}
	guess := func() {
		for range 5 {
			a := e.app()
			a.start()
			st, out := a.password("eve@example.com", "wrong wrong wrong")
			a.wants(st, out, stepSignIn, "invalid_credentials")
		}
	}
	guess()
	if st, out := e.passwordTry("eve@example.com", strongPW); st != 401 {
		t.Errorf("browser after guesses in the app: %d %v", st, out)
	}
	for range 5 {
		e.passwordTry("bob@example.com", "wrong wrong wrong")
	}
	a := e.app()
	a.start()
	st, out := a.password("bob@example.com", strongPW)
	a.wants(st, out, stepSignIn, "invalid_credentials") // the answer of a wrong password
	// ... which is also that of no account.
	_, none := a.password("nobody@example.com", strongPW)
	if none.raw.String() != out.raw.String() {
		t.Errorf("locked %s\nno account %s", out.raw, none.raw)
	}
}

// The endpoint is in the sign-in rate limit, with the browser's.
func TestInAppRateLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	e.gh.limits["login"].PerMinute = 5
	a := e.app()
	limited := false
	for range 10 {
		if st, _ := a.post(url.Values{}, "-"); st == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("never limited")
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "a@example.com", "password": "x"}); st != 429 {
		t.Errorf("the browser's sign-in has its own allowance: %d", st)
	}
}

func TestInAppEmailCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), `
local: {signup: open, email_code: {enabled: true, second_factor: true}, magic_link: {enabled: true}}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
`)
	b := e.browser()
	b.signup("eve@example.com")
	a := e.app()
	_, out := a.start()
	if !slices.Equal(out.Methods, []string{"password", "email_code"}) {
		t.Errorf("methods %v", out.Methods)
	}
	st, out := a.next("auth_method", "email_code", "username", "eve@example.com")
	a.wants(st, out, stepSignIn, "")
	if out.CodeSent != "email_code" {
		t.Errorf("code_sent %v", out.raw)
	}
	code, body := e.mailedCode("eve@example.com", signInCodeSubject)
	if strings.Contains(body, "#token=") || strings.Contains(body, "email-login") {
		t.Errorf("a link no browser could use: %s", body)
	}
	// An address without an account gets the same answer, no sooner, and no mail.
	stranger := e.app()
	stranger.start()
	began := time.Now()
	_, none := stranger.next("auth_method", "email_code", "username", "nobody@example.com")
	if took := time.Since(began); took < emailAnswerTime {
		t.Errorf("answered in %s", took)
	}
	if strings.ReplaceAll(none.raw.String(), stranger.session, "") != strings.ReplaceAll(out.raw.String(), a.session, "") {
		t.Errorf("known %s\nunknown %s", out.raw, none.raw)
	}
	e.gh.waitMail(5 * time.Second)
	if n := e.mail.countTo("nobody@example.com"); n != 0 {
		t.Errorf("%d emails to a stranger", n)
	}
	// The code is good in the sign-in that asked for it only.
	st, no := stranger.next("auth_method", "email_code", "otp", code)
	stranger.wants(st, no, stepSignIn, "invalid_code")
	st, out = a.next("auth_method", "email_code", "otp", code)
	if amr := idtClaims(t, a.tokens(st, out).IDToken).AMR; !slices.Equal(amr, []string{"otp", "email"}) {
		t.Errorf("amr %v", amr)
	}

	// With an authenticator app, the mailbox alone doesn't do; nor twice.
	secret := b.enableTOTP()
	a = e.app()
	a.start()
	a.next("auth_method", "email_code", "username", "eve@example.com")
	code, _ = e.mailedCode("eve@example.com", signInCodeSubject)
	st, out = a.next("auth_method", "email_code", "otp", code)
	a.wants(st, out, stepSecondFactor, "")
	if slices.Contains(out.Methods, "email") {
		t.Errorf("methods %v", out.Methods)
	}
	st, out = a.next("auth_method", "email")
	a.wants(st, out, stepSecondFactor, "method_unavailable")
	st, out = a.next("auth_method", "totp", "otp", otp.Code(secret, time.Now().Unix()/30+1))
	a.tokens(st, out)

	// After a password it does.
	a = e.app()
	a.start()
	a.password("eve@example.com", strongPW)
	st, out = a.next("auth_method", "email")
	a.wants(st, out, stepSecondFactor, "")
	if out.CodeSent != "email" {
		t.Errorf("code_sent: %v", out.raw)
	}
	code, _ = e.mailedCode("eve@example.com", "verification code")
	st, out = a.next("auth_method", "email", "otp", code)
	a.tokens(st, out)
}

// Where someone new may sign up with a code, they can in the app too.
func TestInAppEmailSignup(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), emailSignupYAML)
	a := e.app()
	a.start()
	a.next("auth_method", "email_code", "username", "new@example.com")
	if e.usersAt("new@example.com") != 0 {
		t.Error("an account before the code came back")
	}
	code, _ := e.mailedCode("new@example.com", signupCodeSubject)
	st, out := a.next("auth_method", "email_code", "otp", code)
	if c := idtClaims(t, a.tokens(st, out).IDToken); c.Email != "new@example.com" || c.EmailVerified == nil || !*c.EmailVerified {
		t.Errorf("claims %+v", c)
	}
}

func TestInAppSMS(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), smsTwilioYAML)
	b := e.browser()
	b.signup("eve@example.com")
	b.addPhone(evePhone)
	a := e.app()
	a.start()
	st, out := a.password("eve@example.com", strongPW)
	a.wants(st, out, stepSecondFactor, "")
	st, out = a.next("auth_method", "sms")
	a.wants(st, out, stepSecondFactor, "")
	if out.CodeSent != "sms" {
		t.Errorf("code_sent %v", out.raw)
	}
	st, out = a.next("auth_method", "sms", "otp", e.sms.last(t, evePhone))
	a.tokens(st, out)
}

func TestInAppPasskeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients("    passkey_origins: [\""+androidKey+"\", \"https://localhost\"]\n"), accountsYAML+"passkeys: {enabled: true}\n")
	b := e.browser()
	b.signup("kit@example.com")
	key := newSoftAuthenticator(t, e.issuer, "localhost")
	csrf := account(t, b).CSRF
	_, opts := b.call("POST", "/api/v1/account/passkeys/begin", csrf, nil)
	if st, out := b.call("POST", "/api/v1/account/passkeys/finish", csrf, map[string]any{"name": "Phone", "credential": key.create(opts)}); st != 200 {
		t.Fatalf("adding a passkey: %d %v", st, out)
	}
	options := func(a *nativeApp) reply {
		t.Helper()
		st, out := a.next("auth_method", "passkey")
		if st != 403 || out.Passkey == nil {
			t.Fatalf("options: %d %v", st, out.raw)
		}
		body, err := json.Marshal(out.Passkey)
		if err != nil {
			t.Fatal(err)
		}
		return reply{t: t, body: body}
	}
	for _, origin := range []string{androidKey, "https://localhost"} {
		key.origin = origin
		a := e.app()
		a.start()
		answer := string(key.get(options(a)))
		st, out := a.next("auth_method", "passkey", "credential", answer)
		if amr := idtClaims(t, a.tokens(st, out).IDToken).AMR; !slices.Contains(amr, "hwk") || !slices.Contains(amr, "mfa") {
			t.Errorf("amr %v", amr)
		}
	}
	// A page's answer isn't the app's (someone relaying one), nor another app's.
	for _, origin := range []string{e.issuer, "https://evil.example.com", strings.Replace(androidKey, "AAAA", "BBBB", 1)} {
		key.origin = origin
		a := e.app()
		a.start()
		st, out := a.next("auth_method", "passkey", "credential", string(key.get(options(a))))
		a.wants(st, out, stepSignIn, "passkey_failed")
	}
	// Nor is the app's a page's.
	key.origin = androidKey
	nb := e.browser()
	page, pageCSRF := nb.loginPage(webReq())
	_, opts = nb.call("POST", "/api/v1/interactions/"+page+"/passkey/begin", pageCSRF, nil)
	if st, _ := nb.call("POST", "/api/v1/interactions/"+page+"/passkey/finish", pageCSRF, key.get(opts)); st != 401 {
		t.Errorf("the app's answer on the sign-in page: %d", st)
	}
	// The second step after a password; an answer works once, for its own challenge.
	a := e.app()
	a.start()
	st, out := a.password("kit@example.com", strongPW)
	a.wants(st, out, stepSecondFactor, "")
	stale := string(key.get(options(a)))
	fresh := options(a)
	st, out = a.next("auth_method", "passkey", "credential", stale)
	a.wants(st, out, stepSecondFactor, "passkey_failed")
	st, out = a.next("auth_method", "passkey", "credential", string(key.get(fresh)))
	a.wants(st, out, stepSecondFactor, "passkey_failed") // (the failed try used the challenge up)
	st, out = a.next("auth_method", "passkey", "credential", string(key.get(options(a))))
	a.tokens(st, out)

	// An app without passkeys of its own: not offered first, and an account whose only second
	// step is one goes to the browser.
	other := e.app()
	other.id = "app2"
	st, out = other.start("redirect_uri", appRedirect)
	other.wants(st, out, stepSignIn, "")
	if slices.Contains(out.Methods, "passkey") {
		t.Errorf("methods %v", out.Methods)
	}
	// Recovery codes came with the passkey; without them nothing is left for the app.
	execDB(t, e, "DELETE FROM recovery_codes")
	st, out = other.password("kit@example.com", strongPW)
	other.browserNeeded(st, out, "no_method")
}

// A captcha that is due can't be shown in the app, so it isn't skipped there either.
func TestInAppCaptcha(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), turnstileYAML(", on: [password_login]"))
	a := e.app()
	a.start()
	st, out := a.password("eve@example.com", strongPW)
	a.browserNeeded(st, out, "captcha")
	if out.RequestURI != "" {
		t.Errorf("a request_uri without a redirect_uri: %v", out.raw)
	}
	st, out = a.password("eve@example.com", strongPW)
	a.fails(st, out, 400, errInvalidSession)

	e = newEnv(t, inAppClients(""), turnstileYAML(", mode: after_failures, failures: 2, on: [password_login]"))
	e.browser().signup("kai@example.com")
	a = e.app()
	a.start()
	a.password("kai@example.com", "wrong wrong wrong")
	a.password("kai@example.com", "wrong wrong wrong")
	st, out = a.password("kai@example.com", strongPW)
	a.browserNeeded(st, out, "captcha")
}

// redirect_to_web carries on in the browser with the same request, and the app redeems the
// code with the same key.
func TestInAppContinuesInBrowser(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML+"terms: {version: \"2026-01\", url: https://example.com/terms, required: true}\n")
	b := e.browser()
	r := webReq()
	id, csrf := b.loginPage(r)
	b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "eve@example.com", "name": "Eve", "password": strongPW})
	link := linkToken(t, e.mail.waitFor(t, "eve@example.com", "Confirm your email").Body)
	b.send("/api/v1/email/verify", map[string]any{"token": link, "password": strongPW})

	a := e.app()
	a.start("redirect_uri", appRedirect, "state", "st-1")
	st, out := a.password("eve@example.com", strongPW)
	a.browserNeeded(st, out, "required_actions")
	if out.RequestURI == "" || out.ExpiresIn != 60 {
		t.Fatalf("no request to continue with: %v", out.raw)
	}
	uid := e.userID("eve@example.com")
	if ev := e.lastAudit("login_continued_in_browser", uid); ev == nil || ev.Detail["reason"] != "required_actions" {
		t.Errorf("audit %+v", ev)
	}
	if e.auditCount("login", uid) != 0 {
		t.Error("a sign-in recorded that didn't finish")
	}

	nb := e.browser()
	u := nb.follow(e.issuer + "/authorize?" + fields("client_id", "app", "request_uri", out.RequestURI).Encode())
	if u.Path != "/ui/login" { // from the start: the link carries no sign-in
		t.Fatalf("in the browser: %s", u)
	}
	id = u.Query().Get("i")
	_, ix := nb.interaction(id)
	_, rep := nb.call("POST", "/api/v1/interactions/"+id+"/password", ix.CSRF, map[string]any{"email": "eve@example.com", "password": strongPW})
	u = nb.follow(rep.Redirect)
	if u.Path != "/ui/actions" {
		t.Fatalf("terms: %s", u)
	}
	id = u.Query().Get("i")
	_, act := nb.call("GET", "/api/v1/interactions/"+id+"/actions", "", nil)
	ac := as[apiActions](act)
	nb.call("POST", "/api/v1/interactions/"+id+"/actions/terms", ac.CSRF, map[string]any{"version": "2026-01"})
	_, rep = nb.call("POST", "/api/v1/interactions/"+id+"/actions/continue", ac.CSRF, nil)
	u = nb.follow(rep.Redirect)
	if !strings.HasPrefix(u.String(), appRedirect) || u.Query().Get("state") != "st-1" || u.Query().Get("code") == "" {
		t.Fatalf("back to the app: %s", u)
	}
	if st, tok := a.redeem(u.Query().Get("code"), "redirect_uri", appRedirect); st != 200 || tok.TokenType != "DPoP" {
		t.Errorf("token: %d %+v", st, tok)
	}
	// The terms accepted, the app does it alone.
	a = e.app()
	a.start()
	st, out = a.password("eve@example.com", strongPW)
	a.tokens(st, out)
}

// A browser signed in as someone else doesn't answer for the person at the app.
func TestInAppBrowserAsksWho(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML+"mfa: {required_for: {emails: [mia@example.com]}}\n")
	b := e.browser()
	b.signup("bob@example.com")
	mb := e.browser()
	id, csrf := mb.loginPage(webReq())
	mb.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "mia@example.com", "name": "Mia", "password": strongPW})
	link := linkToken(t, e.mail.waitFor(t, "mia@example.com", "Confirm your email").Body)
	mb.send("/api/v1/email/verify", map[string]any{"token": link, "password": strongPW})

	a := e.app()
	a.start("redirect_uri", appRedirect)
	st, out := a.password("mia@example.com", strongPW)
	a.browserNeeded(st, out, "required_actions")
	if u := b.follow(e.issuer + "/authorize?" + fields("client_id", "app", "request_uri", out.RequestURI).Encode()); u.Path != "/ui/login" {
		t.Errorf("the browser's session answered: %s", u)
	}
}

// An app with a secret is still an app: its refresh tokens are its key's.
func TestInAppConfidentialClient(t *testing.T) {
	t.Parallel()
	const secret = "app-secret-for-tests"
	e := newEnv(t, inAppClients("    secret_hash: "+config.HashSecret(secret)+"\n"), accountsYAML)
	e.browser().signup("eve@example.com")
	a := e.app()
	st, out := a.start()
	a.fails(st, out, 401, "invalid_client")
	st, out = a.start("client_secret", secret)
	a.wants(st, out, stepSignIn, "")
	st, out = a.password("eve@example.com", strongPW)
	a.fails(st, out, 401, "invalid_client") // authenticated on every request
	st, out = a.next("client_id", "app", "client_secret", secret, "auth_method", "password", "username", "eve@example.com", "password", strongPW)
	if st != 200 {
		t.Fatalf("sign-in: %d %v", st, out.raw)
	}
	st, tok := a.redeem(out.Code, "client_secret", secret)
	if st != 200 || tok.TokenType != "DPoP" {
		t.Fatalf("token: %d %+v", st, tok)
	}
	refresh := fields("grant_type", "refresh_token", "client_id", "app", "client_secret", secret, "refresh_token", tok.RefreshToken)
	if st, r := e.requestToken(refresh, "", ""); st != 400 || r.Error != "invalid_grant" {
		t.Errorf("refresh without a proof: %d %+v", st, r)
	}
	if st, r, _ := e.call("POST", "/token", refresh, "", "", dpopHdr(a.key.proof(t, "POST", e.issuer+"/token", nil))); st != 200 || r.TokenType != "DPoP" {
		t.Errorf("refresh with the key: %d %+v", st, r)
	}
}

func TestInAppPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients("    resources: ["+resourceURL+"]\n"), accountsYAML+"mfa: {required_for: {emails: [mia@example.com]}}\n")
	for _, who := range []string{"mia@example.com", "eve@example.com", "zed@other.test"} {
		b := e.browser()
		r := webReq()
		id, csrf := b.loginPage(r)
		b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": who, "name": "X", "password": strongPW})
		link := linkToken(t, e.mail.waitFor(t, who, "Confirm your email").Body)
		b.send("/api/v1/email/verify", map[string]any{"token": link, "password": strongPW})
	}
	try := func(who string, kv ...string) (*nativeApp, int, challengeReply) {
		a := e.app()
		a.start(kv...)
		st, out := a.password(who, strongPW)
		return a, st, out
	}
	// mfa.required_for: set a factor up first, which is done in the browser.
	a, st, out := try("mia@example.com")
	a.browserNeeded(st, out, "required_actions")
	// The resource's access rule.
	a, st, out = try("zed@other.test", "resource", resourceURL)
	a.fails(st, out, 400, "access_denied")
	if e.auditCount("login_denied", e.userID("zed@other.test")) != 1 {
		t.Error("denial not audited")
	}
	a, st, out = try("eve@example.com", "resource", resourceURL)
	a.tokens(st, out)
	// A disabled account, with a sign-in under way or a grant.
	uid := e.userID("eve@example.com")
	a, st, out = try("eve@example.com")
	tok := a.tokens(st, out)
	if err := e.store.SetUserDisabled(e.ctx(), uid, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := a.refresh(tok.RefreshToken); st != 400 {
		t.Errorf("refresh of a disabled account: %d", st)
	}
	a, st, out = try("eve@example.com")
	a.fails(st, out, 400, "access_denied")
}

func TestInAppUnverifiedEmail(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "eve@example.com", "name": "Eve", "password": strongPW})
	a := e.app()
	a.start()
	st, out := a.password("eve@example.com", strongPW)
	a.wants(st, out, stepSignIn, "email_unverified")
	st, out = a.password("eve@example.com", "wrong wrong wrong") // said only with the password
	a.wants(st, out, stepSignIn, "invalid_credentials")
}

func TestInAppStepUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), acrYAML+"passkeys: {enabled: false}\n")
	b := e.browser()
	b.signup("eve@example.com")
	pw := []string{"auth_method", "password", "username", "eve@example.com", "password", strongPW}

	// A level the account can't reach, required: nothing to set up reaches it here.
	a := e.app()
	st, out := a.start(append([]string{"claims", `{"id_token":{"acr":{"essential":true,"value":"urn:test:hwk"}}}`}, pw...)...)
	a.fails(st, out, 400, "unmet_authentication_requirements")
	// One it can with a factor it has yet to set up: in the browser.
	a = e.app()
	st, out = a.start(append([]string{"claims", `{"id_token":{"acr":{"essential":true,"value":"urn:test:mfa"}}}`}, pw...)...)
	a.browserNeeded(st, out, "required_actions")

	secret := b.enableTOTP()
	a = e.app()
	st, out = a.start(append([]string{"acr_values", "urn:test:mfa"}, pw...)...)
	a.wants(st, out, stepSecondFactor, "")
	st, out = a.next("auth_method", "totp", "otp", otp.Code(secret, time.Now().Unix()/30+1))
	if c := idtClaims(t, a.tokens(st, out).IDToken); c.ACR != "urn:test:mfa" {
		t.Errorf("acr %q", c.ACR)
	}

	// An emailed second step makes nothing due by itself, but reaches a level asked for:
	// the step-up proper (step_up in the audit log), in the same sign-in.
	e = newEnv(t, inAppClients(""), `
local: {signup: open, email_code: {enabled: true, second_factor: true}}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
acr: {levels: [{value: "urn:test:pwd"}, {value: "urn:test:mfa", amr: [mfa]}]}
`)
	e.browser().signup("eve@example.com")
	a = e.app()
	st, out = a.start(append([]string{"acr_values", "urn:test:mfa"}, pw...)...)
	a.wants(st, out, stepSecondFactor, "")
	if !slices.Equal(out.Methods, []string{"email"}) || e.auditCount("step_up", e.userID("eve@example.com")) != 1 {
		t.Errorf("step-up: %v", out.raw)
	}
	a.next("auth_method", "email")
	code, _ := e.mailedCode("eve@example.com", "verification code")
	st, out = a.next("auth_method", "email", "otp", code)
	if c := idtClaims(t, a.tokens(st, out).IDToken); c.ACR != "urn:test:mfa" || !slices.Contains(c.AMR, "pwd") {
		t.Errorf("stepped up: %q %v", c.ACR, c.AMR)
	}
	// The mailbox can't step itself up.
	a = e.app()
	a.start("claims", `{"id_token":{"acr":{"essential":true,"value":"urn:test:mfa"}}}`)
	a.next("auth_method", "email_code", "username", "eve@example.com")
	code, _ = e.mailedCode("eve@example.com", signInCodeSubject)
	if st, out = a.next("auth_method", "email_code", "otp", code); st == 200 || out.Step == stepSecondFactor {
		t.Errorf("an emailed code stepped up by another: %d %v", st, out.raw)
	}
}

func TestInAppOrganizations(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients("    organization: required\n"), accountsYAML+orgsOn)
	e.browser().signup("eve@example.com")
	uid := e.userID("eve@example.com")
	try := func(kv ...string) (*nativeApp, int, challengeReply) {
		a := e.app()
		a.start(kv...)
		st, out := a.password("eve@example.com", strongPW)
		return a, st, out
	}
	a, st, out := try()
	a.fails(st, out, 400, "access_denied") // no organization
	for _, o := range []OrgSpec{{Name: "Acme", Slug: "acme"}, {Name: "Beta", Slug: "beta"}, {Name: "Corp", Slug: "corp", Domains: []string{"corp.test"}, Upstream: "test"}} {
		e.mustAdmin(201, "POST", "/organizations", o)
	}
	e.mustAdmin(204, "PUT", "/organizations/acme/members/"+uid, apiOrgRoleBody{Role: "member"})
	a, st, out = try()
	if c := idtClaims(t, a.tokens(st, out).IDToken); c.OrgSlug != "acme" {
		t.Errorf("org %q", c.OrgSlug)
	}
	e.mustAdmin(204, "PUT", "/organizations/beta/members/"+uid, apiOrgRoleBody{Role: "member"})
	a, st, out = try()
	a.browserNeeded(st, out, "organization") // which of the two
	a, st, out = try("organization", "beta")
	if c := idtClaims(t, a.tokens(st, out).IDToken); c.OrgSlug != "beta" {
		t.Errorf("org %q", c.OrgSlug)
	}
	a, st, out = try("organization", "corp")
	a.fails(st, out, 400, "access_denied") // not a member
	// Members of one with a provider sign in there, whatever they know.
	e.mustAdmin(204, "PUT", "/organizations/corp/members/"+uid, apiOrgRoleBody{Role: "member"})
	a, st, out = try("organization", "corp")
	a.browserNeeded(st, out, "provider")
	// And so does everyone at its domain, before any password is looked at.
	a = e.app()
	a.start()
	st, out = a.password("nobody@corp.test", "anything at all")
	a.browserNeeded(st, out, "provider")
}

func TestInAppLDAP(t *testing.T) {
	t.Parallel()
	f := newFakeLDAP(t)
	f.add(ldapPerson(aliceDN, "alice", "8a6f0d0e-1111-4c1b-9a3b-000000000001", "Alice@Example.com", "alice-password", adminsDN))
	e := ldapEnv(t, f, "", inAppClients(""))
	a := e.app()
	st, out := a.start()
	a.wants(st, out, stepSignIn, "")
	st, out = a.password("alice", "nope nope")
	a.wants(st, out, stepSignIn, "invalid_credentials")
	st, out = a.password("alice", "alice-password")
	if c := idtClaims(t, a.tokens(st, out).IDToken); c.Email != "alice@example.com" {
		t.Errorf("claims %+v", c)
	}
	if ev := e.lastAudit("login", e.userID("alice@example.com")); ev == nil || ev.Detail["method"] != "corp" {
		t.Errorf("audit %+v", ev)
	}
}

// An account a provider provisioned signs in there, even with an old password.
func TestInAppProvisionedAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), `
scim:
  clients: [{id: entra, token_hash: `+config.HashSecret(entraToken)+`}]
  link_upstream: test
  trust_email: true
`+accountsYAML)
	id, _ := scimSignedIn(t, e)
	e.browser().signup("eve@example.com")
	hash, err := e.store.PasswordHash(e.ctx(), e.userID("eve@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetPassword(e.ctx(), id, hash); err != nil {
		t.Fatal(err)
	}
	a := e.app()
	a.start()
	st, out := a.password("alice@example.com", strongPW)
	a.browserNeeded(st, out, "provider")
}

// With only providers to sign in with, the app is sent to the browser at once.
func TestInAppProvidersOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""))
	a := e.app()
	st, out := a.start("redirect_uri", appRedirect)
	a.browserNeeded(st, out, "no_method")
	b := e.browser()
	u := b.follow(e.issuer + "/authorize?" + fields("client_id", "app", "request_uri", out.RequestURI).Encode())
	if st, tok := a.redeem(u.Query().Get("code"), "redirect_uri", appRedirect); st != 200 {
		t.Errorf("token: %d %+v", st, tok)
	}
}

func TestInAppDPoPNonce(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML+"dpop: {require_nonce: true}\n")
	a := e.app()
	st, out := a.start()
	a.fails(st, out, 400, "use_dpop_nonce")
	nonce := out.header.Get("DPoP-Nonce")
	st, out = a.post(a.request(), a.key.proof(t, "POST", e.issuer+authorizeChallengePath, func(c *proofClaims) { c.Nonce = nonce }))
	a.wants(st, out, stepSignIn, "")
}

// Two answers at once finish one sign-in.
func TestInAppFinishesOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(""), accountsYAML)
	e.browser().signup("eve@example.com")
	a := e.app()
	a.start()
	codes := make(chan string, 4)
	for range 4 {
		form := fields("auth_session", a.session, "auth_method", "password", "username", "eve@example.com", "password", strongPW)
		proof := a.key.proof(t, "POST", e.issuer+authorizeChallengePath, nil)
		go func() {
			_, out, _ := e.call("POST", authorizeChallengePath, form, "", "", dpopHdr(proof))
			codes <- out.Error
		}()
	}
	done := 0
	for range 4 {
		if <-codes == "" {
			done++
		}
	}
	if done != 1 {
		t.Errorf("%d of 4 requests finished the sign-in", done)
	}
	if n := countRows(t, e, "SELECT count(*) FROM auth_codes WHERE client_id = 'app'"); n != 1 {
		t.Errorf("%d codes", n)
	}
}
