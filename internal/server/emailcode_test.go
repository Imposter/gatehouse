package server

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/otp"
)

const emailCodeYAML = `
local: {signup: open, email_code: {enabled: true}, magic_link: {enabled: true}}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
`

var sixDigits = regexp.MustCompile(`\b\d{6}\b`)

// mailedCode is the code in the latest email to `to` about subject.
func (e *env) mailedCode(to, subject string) (code, body string) {
	e.t.Helper()
	m := e.mail.waitFor(e.t, to, subject)
	code = sixDigits.FindString(m.Body)
	if code == "" {
		e.t.Fatalf("no code in %q", m.Body)
	}
	return code, m.Body
}

// enableTOTP turns on an authenticator app for the signed-in account and returns its secret.
func (b *browser) enableTOTP() []byte {
	b.e.t.Helper()
	csrf := account(b.e.t, b).CSRF
	_, out := b.call("POST", "/api/v1/account/totp", csrf, nil)
	secret, _ := otp.Decode(as[totpSetup](out).Secret)
	if st, _ := b.call("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": otp.Code(secret, time.Now().Unix()/30)}); st != 200 {
		b.e.t.Fatal("totp confirm")
	}
	return secret
}

func (b *browser) askEmailCode(id, csrf, email string) (int, reply) {
	b.e.t.Helper()
	return b.call("POST", "/api/v1/interactions/"+id+"/email-code", csrf, map[string]any{"email": email})
}

func TestEmailCodeSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailCodeYAML)
	e.browser().signup("eve@example.com")

	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	if _, ix := b.interaction(id); ix.Local == nil || !ix.Local.EmailCode || !ix.Local.MagicLink {
		t.Fatalf("login page: %+v", ix.Local)
	}
	st, out := b.askEmailCode(id, csrf, "Eve@Example.com")
	if st != 200 || out.Stage != "email_code" || !as[apiEmailCodeStep](out).Link {
		t.Fatalf("email code: %d %v", st, out)
	}
	code, body := e.mailedCode("eve@example.com", "sign-in code")
	if !strings.Contains(body, "/ui/email-login#token=") {
		t.Errorf("no link in %q", body)
	}
	if st, out := b.call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": "000000"}); st != 401 || out.Error != "invalid_code" {
		t.Errorf("wrong code: %d %v", st, out)
	}
	st, out = b.call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": code})
	if st != 200 {
		t.Fatalf("verify: %d %v", st, out)
	}
	tok := b.finish(out, a)
	if amr := idtClaims(t, tok.IDToken).AMR; !slices.Contains(amr, "email") || !slices.Contains(amr, "otp") || slices.Contains(amr, "mfa") {
		t.Errorf("amr %v", amr)
	}
	// A code works once.
	b2 := e.browser()
	id2, csrf2 := b2.loginPage(webReq())
	if st, _ := b2.call("POST", "/api/v1/interactions/"+id2+"/email-code/verify", csrf2, map[string]any{"code": code}); st != 401 {
		t.Errorf("code reused in another sign-in: %d", st)
	}
}

// An address without an account gets the same answer, and no email; no code works for it.
func TestEmailCodeRevealsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailCodeYAML)
	e.browser().signup("eve@example.com")
	before := e.mail.count()
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	stA, outA := b.askEmailCode(id, csrf, "nobody@example.com")
	b2 := e.browser()
	id2, csrf2 := b2.loginPage(webReq())
	stB, outB := b2.askEmailCode(id2, csrf2, "eve@example.com")
	if stA != stB || outA.String() != outB.String() {
		t.Errorf("answers differ: %d %s / %d %s", stA, outA, stB, outB)
	}
	e.mailedCode("eve@example.com", "sign-in code")
	if n := e.mail.countTo("nobody@example.com"); n != 0 {
		t.Errorf("%d emails to an address without an account", n)
	}
	if e.mail.count() != before+1 {
		t.Errorf("mail sent: %d", e.mail.count()-before)
	}
	for _, c := range []string{"000000", "123456"} {
		if st, out := b.call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": c}); st != 401 || out.Error != "invalid_code" {
			t.Errorf("code for nobody: %d %v", st, out)
		}
	}
	// An unconfirmed address is treated as no account: the code would prove the address,
	// but the account may be someone else's sign-up for it.
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "una@example.com", "password": strongPW}); st != 200 {
		t.Fatal("signup")
	}
	e.mail.waitFor(t, "una@example.com", "Confirm")
	id3, csrf3 := b.loginPage(webReq())
	b.askEmailCode(id3, csrf3, "una@example.com")
	time.Sleep(50 * time.Millisecond)
	e.gh.waitMail(5 * time.Second)
	if n := e.mail.countTo("una@example.com"); n != 1 {
		t.Errorf("unconfirmed account was sent a code: %d emails", n)
	}
}

// Codes are bound to the sign-in they were sent for, and allow a few guesses only.
func TestEmailCodeBindingAndAttempts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailCodeYAML)
	e.browser().signup("eve@example.com")
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	b.askEmailCode(id, csrf, "eve@example.com")
	code, _ := e.mailedCode("eve@example.com", "sign-in code")

	// Another sign-in in the same browser, or the same sign-in from another browser, can't use it.
	other, ocsrf := b.loginPage(webReq())
	if st, _ := b.call("POST", "/api/v1/interactions/"+other+"/email-code/verify", ocsrf, map[string]any{"code": code}); st != 401 {
		t.Errorf("code used for another sign-in: %d", st)
	}
	if st, _ := e.browser().call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": code}); st != 403 {
		t.Errorf("code used from another browser: %d", st)
	}
	for i := range maxCodeAttempts {
		if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": "99999" + string(rune('0'+i))}); st != 401 {
			t.Fatalf("guess %d: %d", i, st)
		}
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": code}); st != 401 {
		t.Errorf("right code after %d guesses: %d", maxCodeAttempts, st)
	}
}

// A sign-in link works in the browser that asked for it, and only there.
func TestMagicLink(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailCodeYAML)
	e.browser().signup("eve@example.com")
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	b.askEmailCode(id, csrf, "eve@example.com")
	_, body := e.mailedCode("eve@example.com", "sign-in code")
	tok := linkToken(t, body)

	// Opened elsewhere (a mail scanner, another device): nothing happens, and it keeps working.
	if st, out := e.browser().send("/api/v1/email/login", map[string]any{"token": tok}); st != 200 || out.Stage != "other_browser" || out.Redirect != "" {
		t.Errorf("link in another browser: %d %v", st, out)
	}
	if st, _ := b.call("POST", "/api/v1/email/login", "", map[string]any{"token": tok}); st != 403 {
		t.Errorf("link without the UI's header: %d", st)
	}
	st, out := b.send("/api/v1/email/login", map[string]any{"token": tok})
	if st != 200 || out.Redirect == "" {
		t.Fatalf("link: %d %v", st, out)
	}
	tr := b.finish(out, a)
	if amr := idtClaims(t, tr.IDToken).AMR; !slices.Contains(amr, "email") {
		t.Errorf("amr %v", amr)
	}
	if st, _ := b.send("/api/v1/email/login", map[string]any{"token": tok}); st != 404 {
		t.Errorf("link reused: %d", st)
	}
}

// An account with a second factor still needs it after an emailed code, and an emailed code
// can be the second step when configured.
func TestEmailCodeAndSecondFactors(t *testing.T) {
	t.Parallel()
	e := newEnv(t, `
local: {signup: open, email_code: {enabled: true, second_factor: true}}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
`)
	b := e.browser()
	b.signup("eve@example.com") // signed in with the password alone: an emailed second
	// step is never asked for by itself
	secret := b.enableTOTP()

	nb := e.browser()
	a := webReq()
	id, csrf := nb.loginPage(a)
	nb.askEmailCode(id, csrf, "eve@example.com")
	code, _ := e.mailedCode("eve@example.com", "sign-in code")
	st, out := nb.call("POST", "/api/v1/interactions/"+id+"/email-code/verify", csrf, map[string]any{"code": code})
	methods := as[apiLoginStep](out).Methods
	if st != 200 || out.Stage != "mfa" || !slices.Contains(methods, "totp") || slices.Contains(methods, "email") {
		t.Fatalf("after the code: %d %v", st, out)
	}
	// The mailbox was the first step, so it can't be the second too, whatever a caller of the
	// API asks for: the page isn't told of it, and it isn't sent.
	if st, out := nb.call("POST", "/api/v1/interactions/"+id+"/mfa/send", csrf, map[string]any{"method": "email"}); st != 400 {
		t.Errorf("second emailed code after an emailed code: %d %v", st, out)
	}
	if _, ix := nb.interaction(id); slices.Contains(ix.Methods, "email") {
		t.Errorf("methods after a reload: %v", ix.Methods)
	}
	st, out = nb.call("POST", "/api/v1/interactions/"+id+"/mfa", csrf, map[string]any{"method": "totp", "code": otp.Code(secret, time.Now().Unix()/30+1)})
	if st != 200 {
		t.Fatalf("totp: %d %v", st, out)
	}
	if amr := idtClaims(t, nb.finish(out, a).IDToken).AMR; !slices.Contains(amr, "email") || !slices.Contains(amr, "mfa") || slices.Contains(amr, "pwd") {
		t.Errorf("amr %v", amr)
	}

	// After a password, the emailed code is offered beside the authenticator app.
	pb := e.browser()
	a = webReq()
	id, csrf = pb.loginPage(a)
	_, out = pb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "eve@example.com", "password": strongPW})
	if !slices.Contains(as[apiLoginStep](out).Methods, "email") {
		t.Fatalf("methods: %v", out)
	}
	if st, _ := pb.call("POST", "/api/v1/interactions/"+id+"/mfa", csrf, map[string]any{"method": "email", "code": "123456"}); st != 401 {
		t.Errorf("email code before one was sent: %d", st)
	}
	if st, out := pb.call("POST", "/api/v1/interactions/"+id+"/mfa/send", csrf, map[string]any{"method": "email"}); st != 200 {
		t.Fatalf("send: %d %v", st, out)
	}
	code, _ = e.mailedCode("eve@example.com", "verification code")
	st, out = pb.call("POST", "/api/v1/interactions/"+id+"/mfa", csrf, map[string]any{"method": "email", "code": code})
	if st != 200 {
		t.Fatalf("email second step: %d %v", st, out)
	}
	if amr := idtClaims(t, pb.finish(out, a).IDToken).AMR; !slices.Contains(amr, "pwd") || !slices.Contains(amr, "email") || !slices.Contains(amr, "mfa") {
		t.Errorf("amr %v", amr)
	}
}

// Asking for a code can need a captcha (on: [email_code]).
func TestEmailCodeCaptcha(t *testing.T) {
	t.Parallel()
	e := newEnv(t, emailCodeYAML+"captcha: {provider: turnstile, site_key: 0x4AAAA-site-key, secret_key: "+captchaSecret+", on: [email_code]}\n")
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	if st, out := b.askEmailCode(id, csrf, "eve@example.com"); st != 403 || out.Error != "captcha_required" {
		t.Errorf("without a captcha: %d %v", st, out)
	}
}
