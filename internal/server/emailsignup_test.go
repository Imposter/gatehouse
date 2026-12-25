package server

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/otp"
	"github.com/Imposter/gatehouse/internal/store"
)

// Signing up with an emailed code alone (local.email_code.signup).

const (
	emailSignupYAML = `
local: {signup: open, email_code: {enabled: true, signup: true}, magic_link: {enabled: true}}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
`
	signupCodeSubject = "sign-up code"
	signInCodeSubject = "sign-in code"
)

func (b *browser) verifyEmailCode(id, csrf, code string) (int, reply) {
	b.e.t.Helper()
	return b.call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": code})
}

// emailSignup signs up with a code for the app's request and returns the tokens.
func (b *browser) emailSignup(email string) tokenReply {
	b.e.t.Helper()
	a := webReq()
	id, csrf := b.loginPage(a)
	if st, out := b.askEmailCode(id, csrf, email); st != 200 || out.Stage != "email_code" {
		b.e.t.Fatalf("asking for a code: %d %v", st, out)
	}
	code, _ := b.e.mailedCode(email, signupCodeSubject)
	st, out := b.verifyEmailCode(id, csrf, code)
	if st != 200 {
		b.e.t.Fatalf("sign-up code: %d %v", st, out)
	}
	return b.finish(out, a)
}

func (e *env) usersAt(email string) int {
	e.t.Helper()
	return countRows(e.t, e, `SELECT COUNT(*) FROM users WHERE email = ?`, email)
}

func TestEmailSignup(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML)
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	if _, ix := b.interaction(id); !ix.Local.EmailSignup {
		t.Fatalf("login page: %+v", ix.Local)
	}
	if st, out := b.askEmailCode(id, csrf, "New@Example.com"); st != 200 || out.Stage != "email_code" {
		t.Fatalf("ask: %d %v", st, out)
	}
	code, body := e.mailedCode("new@example.com", signupCodeSubject)
	if !strings.Contains(body, "/ui/email-login#token=") {
		t.Errorf("no link in %q", body)
	}
	if n := e.usersAt("new@example.com"); n != 0 {
		t.Fatalf("%d accounts before the code came back", n)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	if st, out := b.verifyEmailCode(id, csrf, wrong); st != 401 || out.Error != "invalid_code" {
		t.Errorf("wrong code: %d %v", st, out)
	}
	// Another browser can't use it, even with the code.
	if st, _ := e.browser().verifyEmailCode(id, csrf, code); st != 403 {
		t.Errorf("code used from another browser: %d", st)
	}
	if n := e.usersAt("new@example.com"); n != 0 {
		t.Fatalf("%d accounts after wrong codes", n)
	}
	st, out := b.verifyEmailCode(id, csrf, code)
	if st != 200 {
		t.Fatalf("right code: %d %v", st, out)
	}
	claims := idtClaims(t, b.finish(out, a).IDToken)
	if !slices.Contains(claims.AMR, "email") || slices.Contains(claims.AMR, "pwd") {
		t.Errorf("amr %v", claims.AMR)
	}
	acc := account(t, b)
	if !acc.Profile.EmailVerified || acc.Profile.Email != "new@example.com" || acc.Security.HasPassword || !acc.Security.EmailSignIn {
		t.Errorf("account %+v %+v", acc.Profile, acc.Security)
	}
	if e.auditCount("signup", claims.Subject) != 1 {
		t.Error("sign-up not audited")
	}
	// Next time the same address signs in to the same account, with a sign-in code.
	nb, na := e.browser(), webReq()
	nid, ncsrf := nb.loginPage(na)
	nb.askEmailCode(nid, ncsrf, "new@example.com")
	code, _ = e.mailedCode("new@example.com", signInCodeSubject)
	st, out = nb.verifyEmailCode(nid, ncsrf, code)
	if st != 200 {
		t.Fatalf("signing in: %d %v", st, out)
	}
	if sub := idtClaims(t, nb.finish(out, na).IDToken).Subject; sub != claims.Subject {
		t.Errorf("signed in as %s, signed up as %s", sub, claims.Subject)
	}
}

// The link in the email signs up too, in the browser that asked for it only.
func TestEmailSignupLink(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML)
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	b.askEmailCode(id, csrf, "new@example.com")
	_, body := e.mailedCode("new@example.com", signupCodeSubject)
	tok := map[string]any{"token": linkToken(t, body)}
	if st, out := e.browser().send("/api/v1/email/login", tok); st != 200 || out.Stage != "other_browser" || e.usersAt("new@example.com") != 0 {
		t.Errorf("link in another browser: %d %v", st, out)
	}
	st, out := b.send("/api/v1/email/login", tok)
	if st != 200 || out.Redirect == "" {
		t.Fatalf("link: %d %v", st, out)
	}
	b.finish(out, a)
	if !account(t, b).Profile.EmailVerified {
		t.Error("address not confirmed")
	}
	if st, _ := b.send("/api/v1/email/login", tok); st != 404 {
		t.Errorf("link reused: %d", st)
	}
}

// Off by default, and never more open than local.signup: nobody else gets mail, and every
// address gets the same answer, in the same time.
func TestEmailSignupRespectsSignup(t *testing.T) {
	t.Parallel()
	const smtp = "smtp: {host: mail.test, from: \"Gatehouse <gatehouse@example.com>\"}\n"
	for name, c := range map[string]struct {
		yaml string
		sent []string
	}{
		"off":     {"local: {signup: open, email_code: {enabled: true}}\n", nil},
		"invite":  {"local: {signup: invite, email_code: {enabled: true, signup: true}}\n", nil},
		"domains": {"local: {signup: domains, signup_domains: [example.com], email_code: {enabled: true, signup: true}}\n", []string{"new@example.com"}},
		"open":    {"local: {signup: open, email_code: {enabled: true, signup: true}}\n", []string{"new@example.com", "new@elsewhere.example"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, c.yaml+smtp)
			if _, err := e.store.CreateLocalUser(e.ctx(), "known@example.com", "", true); err != nil {
				t.Fatal(err)
			}
			answers := map[string]bool{}
			for _, email := range []string{"known@example.com", "new@example.com", "new@elsewhere.example"} {
				b := e.browser()
				id, csrf := b.loginPage(webReq())
				start := time.Now()
				st, out := b.askEmailCode(id, csrf, email)
				if took := time.Since(start); took < emailAnswerTime {
					t.Errorf("%s: answered after %s", email, took)
				}
				answers[http.StatusText(st)+out.String()] = true
				start = time.Now()
				st, out = b.verifyEmailCode(id, csrf, "not it")
				if took := time.Since(start); took < emailAnswerTime {
					t.Errorf("%s: a wrong code answered after %s", email, took)
				}
				if st != 401 || out.Error != "invalid_code" {
					t.Errorf("%s: wrong code: %d %v", email, st, out)
				}
				e.gh.waitMail(5 * time.Second)
				want := 0
				if email == "known@example.com" || slices.Contains(c.sent, email) {
					want = 1
				}
				if n := e.mail.countTo(email); n != want {
					t.Errorf("%s: %d emails, want %d", email, n, want)
				}
			}
			if len(answers) != 1 {
				t.Errorf("answers differ: %v", answers)
			}
		})
	}
}

func TestEmailSignupConfig(t *testing.T) {
	t.Parallel()
	const head = "issuer: https://id.example.com\nsmtp: {host: mail.test, from: id@example.com}\n"
	if _, err := config.Parse([]byte(head+"local: {signup: open, email_code: {signup: true}}\n"), t.TempDir()); err == nil || !strings.Contains(err.Error(), "email_code.signup") {
		t.Errorf("without email codes: %v", err)
	}
	cfg, err := config.Parse([]byte(head+"local: {signup: open, email_code: {signup: true}, magic_link: {enabled: true}}\n"), t.TempDir())
	if err != nil || !cfg.EmailSignup() {
		t.Errorf("with magic links: %v", err)
	}
}

// Someone else's unproven claim to an address neither blocks its owner nor becomes theirs.
func TestEmailSignupOverUnprovenClaims(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML)
	// A password sign-up nobody confirmed: gone once the owner proves the address.
	sb := e.browser()
	id, csrf := sb.loginPage(webReq())
	if st, _ := sb.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "ann@example.com", "name": "Not Ann", "password": strongPW}); st != 200 {
		t.Fatal("signup")
	}
	b := e.browser()
	b.emailSignup("ann@example.com")
	acc := account(t, b)
	if acc.Profile.Name != "" || acc.Security.HasPassword || e.usersAt("ann@example.com") != 1 {
		t.Errorf("the owner got the other person's account: %+v", acc.Profile)
	}
	if st, _ := e.passwordTry("ann@example.com", strongPW); st != 401 {
		t.Errorf("the other person's password signs in: %d", st)
	}

	// An invitation is the owner's: its account, with what it was given, and its link is spent.
	inv, link, _, err := e.gh.Invite(e.ctx(), "ivy@example.com", "Ivy")
	if err != nil {
		t.Fatal(err)
	}
	ib := e.browser()
	if sub := idtClaims(t, ib.emailSignup("ivy@example.com").IDToken).Subject; sub != inv.ID {
		t.Errorf("signed up as %s, invited as %s", sub, inv.ID)
	}
	if st, _ := e.browser().send("/api/v1/password/reset", map[string]any{"token": linkToken(t, link), "password": strongPW}); st != 404 {
		t.Errorf("invitation still sets a password: %d", st)
	}

	// Disabled accounts keep their address.
	dis, err := e.store.CreateLocalUser(e.ctx(), "dan@example.com", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetUserDisabled(e.ctx(), dis.ID, true); err != nil {
		t.Fatal(err)
	}
	db := e.browser()
	id, csrf = db.loginPage(webReq())
	db.askEmailCode(id, csrf, "dan@example.com")
	e.gh.waitMail(5 * time.Second)
	if n := e.mail.countTo("dan@example.com"); n != 0 {
		t.Errorf("%d emails to a disabled account's address", n)
	}
}

// With require_verified_email off, an unconfirmed account may be in use. It stays its
// user's, apart from the owner's, who can still have a password of their own.
func TestEmailSignupBesideUsedAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t, `
local: {signup: open, require_verified_email: false, email_code: {enabled: true, signup: true}}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
`)
	sb := e.browser()
	a := webReq()
	id, csrf := sb.loginPage(a)
	st, out := sb.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "ann@example.com", "password": strongPW})
	if st != 200 {
		t.Fatalf("signup: %d %v", st, out)
	}
	other := idtClaims(t, sb.finish(out, a).IDToken).Subject
	b := e.browser()
	owner := idtClaims(t, b.emailSignup("ann@example.com").IDToken).Subject
	if owner == other {
		t.Fatal("the owner got the other person's account")
	}
	const ownPW = "an entirely different one"
	if st, out := b.call("POST", "/api/v1/account/password", account(t, b).CSRF, map[string]any{"new": ownPW}); st != 204 {
		t.Fatalf("the owner's password: %d %v", st, out)
	}
	if sub := idtClaims(t, e.browser().passwordLogin("ann@example.com", ownPW).IDToken).Subject; sub != owner {
		t.Errorf("signed in as %s", sub)
	}
}

// Two codes for one address, in two browsers: one account.
func TestEmailSignupTwice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML)
	type attempt struct {
		b              *browser
		a              *authReq
		id, csrf, code string
	}
	var tries []attempt
	for range 2 {
		x := attempt{b: e.browser(), a: webReq()}
		x.id, x.csrf = x.b.loginPage(x.a)
		x.b.askEmailCode(x.id, x.csrf, "new@example.com")
		x.code, _ = e.mailedCode("new@example.com", signupCodeSubject)
		tries = append(tries, x)
	}
	subs := map[string]bool{}
	for _, x := range tries {
		st, out := x.b.verifyEmailCode(x.id, x.csrf, x.code)
		if st != 200 {
			t.Fatalf("verify: %d %v", st, out)
		}
		subs[idtClaims(t, x.b.finish(out, x.a).IDToken).Subject] = true
	}
	if len(subs) != 1 || e.usersAt("new@example.com") != 1 {
		t.Errorf("accounts: %v", subs)
	}
}

// Guesses at sign-up codes are limited for the address, across codes: per network, and by
// the account lockout when it is on.
func TestEmailSignupGuesses(t *testing.T) {
	t.Parallel()
	for name, yaml := range map[string]string{
		"per network": "",
		"lockout":     "lockout: {max_failures: 3, window: 15m, duration: 15m}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, emailSignupYAML+yaml)
			limit := e.cfg.Local.MaxFailedLogins
			if e.cfg.Lockout.Enabled() {
				limit = e.cfg.Lockout.MaxFailures
			}
			for range limit {
				b := e.browser() // a new code each time, so only the address's count matters
				id, csrf := b.loginPage(webReq())
				b.askEmailCode(id, csrf, "new@example.com")
				if st, _ := b.verifyEmailCode(id, csrf, "not it"); st != 401 {
					t.Fatalf("wrong code: %d", st)
				}
			}
			b := e.browser()
			id, csrf := b.loginPage(webReq())
			b.askEmailCode(id, csrf, "new@example.com")
			code, _ := e.mailedCode("new@example.com", signupCodeSubject)
			if st, out := b.verifyEmailCode(id, csrf, code); st != 401 || out.Error != "invalid_code" {
				t.Errorf("right code after %d wrong ones: %d %v", limit, st, out)
			}
			// Other addresses aren't affected.
			e.browser().emailSignup("other@example.com")
		})
	}
}

// Where only sign-up needs a captcha, a code that can sign someone up needs it too, whoever
// asks.
func TestEmailSignupCaptcha(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML+"captcha: {provider: turnstile, site_key: 0x4AAAA-site-key, secret_key: "+captchaSecret+", on: [signup]}\n")
	if _, err := e.store.CreateLocalUser(e.ctx(), "known@example.com", "", true); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	for _, email := range []string{"new@example.com", "known@example.com"} {
		if st, out := b.askEmailCode(id, csrf, email); st != 403 || out.Error != captchaRequired {
			t.Errorf("%s without a captcha: %d %v", email, st, out)
		}
	}
	_, ix := b.interaction(id)
	body := map[string]any{"email": "new@example.com", "captcha": e.captcha.issue(config.CaptchaSignup, ix.Captcha.CData)}
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/email-code", csrf, body); st != 200 {
		t.Errorf("with a captcha: %d %v", st, out)
	}
}

// Confirming it's you signs nobody new up.
func TestEmailSignupNotWhenConfirming(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML)
	b := e.browser()
	id := b.follow(e.issuer + "/account?reauth=1").Query().Get("i")
	_, ix := b.interaction(id)
	if ix.Local.EmailSignup {
		t.Error("offered")
	}
	if st, _ := b.askEmailCode(id, ix.CSRF, "new@example.com"); st != 200 {
		t.Errorf("ask: %d", st)
	}
	e.gh.waitMail(5 * time.Second)
	if n := e.mail.countTo("new@example.com"); n != 0 {
		t.Errorf("%d emails", n)
	}
}

// staleSession makes the browser's sign-in too old for sensitive changes.
func (b *browser) staleSession(userID string) {
	b.e.t.Helper()
	execDB(b.e.t, b.e, `UPDATE sessions SET auth_time = ? WHERE user_id = ?`, time.Now().Add(-time.Hour).Unix(), userID)
}

// An account without a password can do everything on the account page: confirm it's them
// with a code, add a passkey and an authenticator app, link and unlink a provider, set a
// password and remove it, and be deleted.
func TestPasswordlessAccount(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML+"passkeys: {enabled: true}\n")
	b := e.browser()
	const email = "new@example.com"
	uid := idtClaims(t, b.emailSignup(email).IDToken).Subject
	csrf := func() string { return account(t, b).CSRF }

	// Re-authentication.
	b.staleSession(uid)
	if st, out := b.call("POST", "/api/v1/account/totp", csrf(), nil); st != 401 || out.Error != "reauth_required" {
		t.Fatalf("stale session: %d %v", st, out)
	}
	id := b.follow(e.issuer + "/account?reauth=1").Query().Get("i")
	_, ix := b.interaction(id)
	b.askEmailCode(id, ix.CSRF, email)
	code, _ := e.mailedCode(email, signInCodeSubject)
	if st, out := b.verifyEmailCode(id, ix.CSRF, code); st != 200 {
		t.Fatalf("confirming with a code: %d %v", st, out)
	}

	// A provider linked, and unlinked again: the emailed code remains.
	e.idp.setUser(fakeUser{Sub: "new-google", Email: "new@gmail.example", Verified: true})
	if u := b.link("test"); u.Query().Get("notice") != "linked" {
		t.Fatalf("link ended at %s", u)
	}
	ids := account(t, b).Security.Identities
	if st, out := b.call("DELETE", "/api/v1/account/identities/"+ids[0].ID, csrf(), nil); st != 204 {
		t.Errorf("unlink: %d %v", st, out)
	}

	// Forgot password gives it its first password, with a link to the confirmed address.
	if st, _ := e.browser().send("/api/v1/password/forgot", map[string]any{"email": email}); st != 200 {
		t.Fatalf("forgot: %d", st)
	}
	tok := linkToken(t, e.mail.waitFor(t, email, "Reset your password").Body)
	if st, out := e.browser().send("/api/v1/password/reset", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		t.Fatalf("reset: %d %v", st, out)
	}
	if sub := idtClaims(t, b.passwordLogin(email, strongPW).IDToken).Subject; sub != uid {
		t.Errorf("the reset password signs in to %s", sub)
	}
	if st, out := b.call("DELETE", "/api/v1/account/password", csrf(), nil); st != 204 {
		t.Errorf("removing the password: %d %v", st, out)
	}
	if st, out := b.call("POST", "/api/v1/account/password", csrf(), map[string]any{"new": strongPW}); st != 204 {
		t.Errorf("setting a password: %d %v", st, out)
	}
	if st, _ := b.call("DELETE", "/api/v1/account/password", csrf(), nil); st != 204 {
		t.Errorf("removing it again: %d", st)
	}

	// Second factors follow the emailed code.
	secret := b.enableTOTP()
	iu, _ := url.Parse(e.issuer)
	auth := newSoftAuthenticator(t, e.issuer, iu.Hostname())
	_, opts := b.call("POST", "/api/v1/account/passkeys/begin", csrf(), nil)
	if st, out := b.call("POST", "/api/v1/account/passkeys/finish", csrf(), map[string]any{"name": "Phone", "credential": auth.create(opts)}); st != 200 {
		t.Fatalf("passkey: %d %v", st, out)
	}
	nb, a := e.browser(), webReq()
	nid, ncsrf := nb.loginPage(a)
	nb.askEmailCode(nid, ncsrf, email)
	code, _ = e.mailedCode(email, signInCodeSubject)
	st, out := nb.verifyEmailCode(nid, ncsrf, code)
	if m := as[apiLoginStep](out).Methods; st != 200 || !slices.Contains(m, factorTOTP) || !slices.Contains(m, factorPasskey) {
		t.Fatalf("after the code: %d %v", st, out)
	}
	st, out = nb.call("POST", "/api/v1/interactions/"+nid+"/mfa", ncsrf, map[string]any{"method": factorTOTP, "code": otp.Code(secret, time.Now().Unix()/30+1)})
	if st != 200 {
		t.Fatalf("second step: %d %v", st, out)
	}
	nb.finish(out, a)
	// The passkey can go: the emailed code remains.
	if st, out := b.call("DELETE", "/api/v1/account/passkeys/"+account(t, b).Security.Passkeys[0].ID, csrf(), nil); st != 204 {
		t.Errorf("removing the passkey: %d %v", st, out)
	}

	if st, out := b.call("DELETE", "/api/v1/account", csrf(), map[string]any{"confirm": "delete"}); st != 200 {
		t.Fatalf("deletion: %d %v", st, out)
	}
	if n := e.usersAt(email); n != 0 {
		t.Errorf("%d accounts left", n)
	}
}

// Emailed codes off again: they no longer count as a way in, so the last other one stays.
func TestPasswordlessLastSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	e.idp.setUser(fakeUser{Sub: "gus", Email: "gus@example.com", Verified: true})
	b := e.browser()
	a := webReq()
	id, _ := b.loginPage(a)
	_, ix := b.interaction(id)
	b.follow(ix.Providers[0].LoginURL)
	acc := account(t, b)
	if acc.Security.EmailSignIn {
		t.Error("emailed codes are off")
	}
	if st, out := b.call("DELETE", "/api/v1/account/identities/"+acc.Security.Identities[0].ID, acc.CSRF, nil); st != 409 || out.Error != "last_sign_in_method" {
		t.Errorf("removed the only way in: %d %v", st, out)
	}
	// Nor does "forgot password" reach an account that only a provider signs in to.
	e.browser().send("/api/v1/password/forgot", map[string]any{"email": "gus@example.com"})
	e.gh.waitMail(5 * time.Second)
	if n := e.mail.countTo("gus@example.com"); n != 0 {
		t.Errorf("%d emails", n)
	}
}

// Realms sign people up apart, each by its own settings, and the sign-up ends in the app's
// authorization code flow with PKCE and DPoP.
func TestEmailSignupRealmsAndDPoP(t *testing.T) {
	t.Parallel()
	const on = "local: {enabled: true, signup: open, email_code: {enabled: true, signup: true}}\n    smtp: {host: mail.test, from: id@example.com}\n"
	envs := newRealmsEnv(t, strings.Replace(twoRealms, "    admin: {token_hash: \"{acme_admin}\"}\n", "    admin: {token_hash: \"{acme_admin}\"}\n    "+on, 1))
	e := envs["acme"]
	e.gh.mailer = e.mail
	e.mail.idle = func() { e.gh.waitMail(5 * time.Second) }
	e.startMail(t)

	b, a, k := e.browser(), webReq(), newDPoPKey(t)
	id, csrf := b.loginPage(a)
	if st, _ := b.askEmailCode(id, csrf, "new@example.com"); st != 200 {
		t.Fatalf("ask: %d", st)
	}
	code, _ := e.mailedCode("new@example.com", signupCodeSubject)
	st, out := b.verifyEmailCode(id, csrf, code)
	if st != 200 {
		t.Fatalf("verify: %d %v", st, out)
	}
	authCode := e.codeFrom(b.follow(out.Redirect), a)
	st, tok, _ := e.call("POST", "/token", codeForm(a, authCode), "web", e.webCSec, dpopHdr(k.proof(t, "POST", e.issuer+"/token", nil)))
	if st != 200 || tok.TokenType != "DPoP" || cnfOf(t, tok.AccessToken).Cnf.JKT != k.jkt(t) {
		t.Fatalf("token: %d %+v", st, tok)
	}
	if _, err := e.store.UserByVerifiedEmail(e.ctx(), "new@example.com"); err != nil {
		t.Errorf("no account in the realm: %v", err)
	}
	if _, err := envs["default"].store.UserByVerifiedEmail(e.ctx(), "new@example.com"); err != store.ErrNotFound {
		t.Errorf("an account in the other realm: %v", err)
	}
}

// An organization's people sign up at its provider, not with a code.
func TestEmailSignupHomeRealm(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailSignupYAML+"organizations: {enabled: true}\n")
	if _, err := e.gh.CreateOrg(e.ctx(), OrgSpec{Slug: "acme", Name: "Acme", Domains: []string{"acme.example"}, Upstream: "test"}, "test"); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	if st, out := b.askEmailCode(id, csrf, "new@acme.example"); st != 200 || !strings.Contains(out.Redirect, "/login/test?") {
		t.Errorf("an organization's address: %d %v", st, out)
	}
}
