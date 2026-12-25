package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/captcha"
	"github.com/Imposter/gatehouse/internal/config"
)

const captchaSecret = "captcha-secret-key-never-in-browsers"

func turnstileYAML(extra string) string {
	return accountsYAML + "captcha: {provider: turnstile, site_key: 0x4AAAA-site-key, secret_key: " + captchaSecret + extra + "}\n"
}

// uiPage fetches a UI page and returns its Content-Security-Policy.
func (e *env) pageCSP(page string) string {
	e.t.Helper()
	res, err := http.Get(e.issuer + "/ui/" + page)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.Header.Get("Content-Security-Policy")
}

func TestCaptchaTurnstile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, turnstileYAML(""))
	e.browser().signupWithCaptcha("lee@example.com")

	// The provider's origins are allowed on the pages that show the widget, and nowhere else.
	csp := e.pageCSP("login")
	for _, want := range []string{"script-src 'self' https://challenges.cloudflare.com;", "frame-src https://challenges.cloudflare.com;", "style-src 'self' 'nonce-", "default-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("login CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "google") {
		t.Errorf("login CSP: %s", csp)
	}
	if csp := e.pageCSP("account"); strings.Contains(csp, "cloudflare") {
		t.Errorf("account page CSP allows the provider: %s", csp)
	}

	b := e.browser()
	id, csrf := b.loginPage(webReq())
	st, out := b.call("GET", "/api/v1/interactions/"+id, "", nil)
	if strings.Contains(out.String(), captchaSecret) {
		t.Fatal("the secret key reached the browser")
	}
	cp := as[interactionView](out).Captcha
	if st != 200 || cp == nil || cp.Provider != "turnstile" || cp.SiteKey != "0x4AAAA-site-key" || !slices.Contains(cp.Required, config.CaptchaPasswordLogin) || len(cp.CData) != 32 {
		t.Fatalf("captcha settings: %d %+v", st, cp)
	}
	login := func(tok string) (int, reply) {
		return b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "lee@example.com", "password": strongPW, "captcha": tok})
	}
	for name, tok := range map[string]string{
		"another action":      e.captcha.issue("signup", cp.CData),
		"another interaction": e.captcha.issue(config.CaptchaPasswordLogin, strings.Repeat("0", 32)),
		"another site":        e.captcha.issue(config.CaptchaPasswordLogin, cp.CData, func(a *captcha.Response) { a.Hostname = "evil.example" }),
		"unsuccessful":        e.captcha.issue(config.CaptchaPasswordLogin, cp.CData, func(a *captcha.Response) { a.Success = false }),
		"solved long ago":     e.captcha.issue(config.CaptchaPasswordLogin, cp.CData, func(a *captcha.Response) { a.ChallengeTS = "2020-01-01T00:00:00Z" }),
		"unknown token":       "made-up",
	} {
		if st, out := login(tok); st != 403 || out.Error != captchaFailed {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	if st, out := login(""); st != 403 || out.Error != captchaRequired {
		t.Errorf("no captcha: %d %v", st, out)
	}
	e.captcha.setDown(true)
	if st, out := login(e.captcha.issue(config.CaptchaPasswordLogin, cp.CData)); st != 503 || out.Error != captchaUnavailable {
		t.Errorf("provider down (fail closed): %d %v", st, out)
	}
	e.captcha.setDown(false)

	// A token works once, even if the provider would take it again.
	e.captcha.mu.Lock()
	e.captcha.reuse = true
	e.captcha.mu.Unlock()
	good := e.captcha.issue(config.CaptchaPasswordLogin, cp.CData)
	st, out = login(good)
	if st != 200 {
		t.Fatalf("good captcha: %d %v", st, out)
	}
	once := e.captcha.issue(config.CaptchaPasswordForgot, "")
	for i, want := range []int{200, 403} {
		if st, out := e.browser().send("/api/v1/password/forgot", map[string]any{"email": "lee@example.com", "captcha": once}); st != want {
			t.Errorf("reset request %d with one token: %d %v", i, st, out)
		}
	}
	e.captcha.mu.Lock()
	for _, s := range e.captcha.secrets {
		if s != captchaSecret {
			t.Errorf("siteverify got secret %q", s)
		}
	}
	e.captcha.mu.Unlock()

	// The pages outside an interaction learn the settings from /api/v1/config.
	_, out = e.browser().call("GET", "/api/v1/config", "", nil)
	if c := as[apiUIConfig](out).Captcha; c == nil || c.CData != "" || !slices.Contains(c.Required, config.CaptchaPasswordForgot) {
		t.Errorf("config captcha: %+v", c)
	}
	if st, out := e.browser().send("/api/v1/password/forgot", map[string]any{"email": "lee@example.com"}); st != 403 || out.Error != captchaRequired {
		t.Errorf("forgot without captcha: %d %v", st, out)
	}
	if st, out := e.browser().send("/api/v1/password/forgot", map[string]any{"email": "lee@example.com", "captcha": e.captcha.issue(config.CaptchaPasswordForgot, "")}); st != 200 {
		t.Errorf("forgot with captcha: %d %v", st, out)
	}
	if st, out := e.browser().send("/api/v1/device", map[string]any{"user_code": "BCDF-GHJK"}); st != 403 || out.Error != captchaRequired {
		t.Errorf("device code without captcha: %d %v", st, out)
	}
	if st, out := e.browser().send("/api/v1/device", map[string]any{"user_code": "BCDF-GHJK", "captcha": e.captcha.issue(config.CaptchaDeviceCode, "")}); st != 400 || out.Error != "invalid_code" {
		t.Errorf("device code with captcha: %d %v", st, out)
	}
}

// signupWithCaptcha signs up and verifies an account where sign-up needs a captcha.
func (b *browser) signupWithCaptcha(email string) {
	b.e.t.Helper()
	id, csrf := b.loginPage(webReq())
	_, ix := b.interaction(id)
	body := map[string]any{"email": email, "name": "Pat", "password": strongPW}
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, body); st != 403 || out.Error != captchaRequired {
		b.e.t.Fatalf("sign-up without captcha: %d %v", st, out)
	}
	body["captcha"] = b.e.captcha.issue(config.CaptchaSignup, ix.Captcha.CData)
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, body); st != 200 || out.Stage != "check_email" {
		b.e.t.Fatalf("sign-up: %d %v", st, out)
	}
	tok := linkToken(b.e.t, b.e.mail.waitFor(b.e.t, email, "Confirm your email").Body)
	if st, out := b.send("/api/v1/email/verify", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		b.e.t.Fatalf("verify %d %v", st, out)
	}
}

func TestCaptchaRecaptchaV3(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"captcha: {provider: recaptcha_v3, site_key: site-v3, secret_key: "+captchaSecret+", min_score: 0.7, on: [password_forgot]}\n")
	csp := e.pageCSP("forgot")
	for _, want := range []string{"https://www.google.com/recaptcha/", "https://www.gstatic.com/recaptcha/", "frame-src https://www.google.com/recaptcha/"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	score := func(v float64) func(*captcha.Response) {
		return func(a *captcha.Response) { a.Score = &v }
	}
	forgot := func(tok string) (int, reply) {
		return e.browser().send("/api/v1/password/forgot", map[string]any{"email": "x@example.com", "captcha": tok})
	}
	if st, out := forgot(e.captcha.issue(config.CaptchaPasswordForgot, "", score(0.3))); st != 403 || out.Error != captchaFailed {
		t.Errorf("low score: %d %v", st, out)
	}
	if st, out := forgot(e.captcha.issue(config.CaptchaPasswordForgot, "")); st != 403 || out.Error != captchaFailed {
		t.Errorf("no score: %d %v", st, out)
	}
	if st, out := forgot(e.captcha.issue("password_login", "", score(0.9))); st != 403 || out.Error != captchaFailed {
		t.Errorf("another action: %d %v", st, out)
	}
	if st, out := forgot(e.captcha.issue(config.CaptchaPasswordForgot, "", score(0.9))); st != 200 {
		t.Errorf("good score: %d %v", st, out)
	}
	// Flows not listed in on need none.
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "x@example.com", "password": strongPW}); st != 401 {
		t.Errorf("password sign-in isn't guarded: %d %v", st, out)
	}
}

// In after_failures mode the captcha is only asked for once a network or an address has
// failed, and the same way whether or not the address has an account.
func TestCaptchaAfterFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, turnstileYAML(", mode: after_failures, failures: 2, on: [password_login]"))
	e.browser().signup("kai@example.com") // no captcha for sign-up: not guarded
	try := func(email, pw, tok string) (int, reply, string) {
		b := e.browser()
		id, csrf := b.loginPage(webReq())
		_, ix := b.interaction(id)
		if tok == "issue" {
			tok = e.captcha.issue(config.CaptchaPasswordLogin, ix.Captcha.CData)
		}
		st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": email, "password": pw, "captcha": tok})
		return st, out, strings.Join(ix.Captcha.Required, ",")
	}
	if st, _, req := try("kai@example.com", "wrong wrong wrong", ""); st != 401 || req != "" {
		t.Fatalf("first failure: %d, required %q", st, req)
	}
	if st, _, _ := try("nobody@example.com", "wrong wrong wrong", ""); st != 401 {
		t.Fatalf("second failure: %d", st)
	}
	// The network has failed twice: every address now needs a captcha, and the login page
	// says so up front.
	for _, email := range []string{"kai@example.com", "someone@example.com"} {
		st, out, req := try(email, strongPW, "")
		if st != 403 || out.Error != captchaRequired || req != config.CaptchaPasswordLogin {
			t.Errorf("%s after failures: %d %v, required %q", email, st, out, req)
		}
	}
	if st, out, _ := try("kai@example.com", strongPW, "issue"); st != 200 {
		t.Errorf("with a captcha: %d %v", st, out)
	}
}

// A realm can set its own captcha, or none.
func TestCaptchaPerRealm(t *testing.T) {
	t.Parallel()
	cfg, err := config.Parse([]byte(`
captcha: {provider: turnstile, site_key: site, secret_key: secret}
upstreams: [{id: g, issuer: "https://accounts.google.com", client_id: x, client_secret: y}]
realms:
  - id: default
    issuer: https://id.example.com
  - id: acme
    issuer: https://id.example.com/realms/acme
    captcha: {provider: recaptcha_v2, site_key: acme-site, secret_key: acme-secret, invisible: true}
  - id: open
    issuer: https://id.example.com/realms/open
    captcha: {on: [signup]}
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Realm("acme").Captcha; c.Provider != "recaptcha_v2" || !c.Invisible || c.SiteKey != "acme-site" {
		t.Errorf("acme: %+v", c)
	}
	if c := cfg.Realm("open").Captcha; c.Provider != "turnstile" || !slices.Equal(c.On, []string{"signup"}) {
		t.Errorf("open: %+v", c)
	}
}
