package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Regression tests for the second security review (of 85f4942): each is the review's
// attack, asserting that it now fails.

const proxyYAML = "trusted_proxies: [\"127.0.0.1/32\"]\n"

type xff struct {
	ip string
	rt http.RoundTripper
}

func (x xff) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", x.ip)
	return x.rt.RoundTrip(r)
}

// from is a browser whose requests arrive (through the trusted proxy) from ip.
func (e *env) from(ip string) *browser {
	b := e.browser()
	b.c.Transport = xff{ip, http.DefaultTransport}
	return b
}

// via is the same browser (cookies) seen from another address.
func (b *browser) via(ip string) *browser {
	return &browser{e: b.e, jar: b.jar, c: &http.Client{Jar: b.jar, Transport: xff{ip, http.DefaultTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *browser) tryPassword(email, pw string) (int, map[string]any) {
	id, csrf := b.loginPage(webReq())
	return b.api("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": email, "password": pw})
}

// N3: guesses from many networks pause password sign-in for new networks, but not for
// the networks the owner has signed in from.
func TestAccountWideLockSparesKnownNetworks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	owner := e.from("198.51.100.1")
	owner.signup("owner@example.com")
	if st, _ := e.from("198.51.100.1").tryPassword("owner@example.com", strongPW); st != 200 {
		t.Fatal("owner sign-in")
	}
	for n := range 11 { // the 51st finds the limit reached and starts the lock
		for i := range 5 {
			// Spread over IPv4 addresses so the wider rate limits don't stop it first.
			e.from(fmt.Sprintf("192.0.%d.%d", n, i+1)).tryPassword("owner@example.com", "wrong wrong wrong")
		}
	}
	e.mail.waitFor(t, "owner@example.com", "Too many sign-in attempts")
	if st, out := e.from("198.51.100.1").tryPassword("owner@example.com", strongPW); st != 200 {
		t.Errorf("owner locked out on their own network: %d %v", st, out)
	}
	if st, _ := e.from("203.0.113.50").tryPassword("owner@example.com", strongPW); st == 200 {
		t.Error("a new network signed in during the account-wide pause")
	}
}

// N5: second-factor guesses are limited per account, wherever they come from.
func TestCodeGuessesLimitedAcrossNetworks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	b := e.from("198.51.100.1")
	b.signup("mfa@example.com")
	csrf := account(t, b)["csrf"].(string)
	_, setup := b.api("POST", "/api/v1/account/totp", csrf, nil)
	secret, _ := b32.DecodeString(setup["secret"].(string))
	if st, _ := b.api("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": totpCode(secret, time.Now().Unix()/30)}); st != 200 {
		t.Fatal("confirm")
	}
	atk := e.from("192.0.2.1")
	id, icsrf := atk.loginPage(webReq())
	if _, out := atk.api("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "mfa@example.com", "password": strongPW}); out["stage"] != "mfa" {
		t.Fatal(out)
	}
	checked := 0
	for n := range 20 {
		v := atk.via(fmt.Sprintf("192.0.%d.1", n+10))
		for i := range 5 {
			if st, _ := v.api("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": fmt.Sprintf("%06d", n*5+i)}); st == 401 {
				checked++
			}
		}
	}
	if checked > 5 {
		t.Errorf("%d code guesses checked; max_failed_logins is 5", checked)
	}
}

// N2: many networks in one allocation can't deny sign-in to everyone else.
func TestWideAllocationCannotBlockEveryone(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.7").signup("user@example.com")
	// The defaults (the test harness turns rate limits off).
	e.gh.limits["login"].perMinute = 20
	e.gh.limits["login/56"].perMinute = 80
	e.gh.limits["login/48"].perMinute = 320
	limited := 0
	for n := range 50 {
		c := &http.Client{Transport: xff{fmt.Sprintf("2001:db8:0:%x::1", n), http.DefaultTransport}}
		for range 20 {
			res, err := c.Post(e.issuer+"/api/v1/password/forgot", "application/json", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode == 429 {
				limited++
			}
			res.Body.Close()
		}
	}
	if limited == 0 {
		t.Error("50 /64s of one /56 were never limited")
	}
	if st, out := e.from("203.0.113.9").tryPassword("user@example.com", strongPW); st != 200 {
		t.Errorf("a user elsewhere was refused: %d %v", st, out)
	}
}

// N1: requests that never finish sending their body don't hold up anyone else.
func TestSlowBodiesDoNotBlockSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	e.browser().signup("user@example.com")
	host := strings.TrimPrefix(e.issuer, "http://")
	for range 40 {
		c, err := net.Dial("tcp", strings.Replace(host, "localhost", "127.0.0.1", 1))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST /api/v1/password/forgot HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nX-Gatehouse: 1\r\nContent-Length: 100\r\n\r\n{", host)
	}
	time.Sleep(200 * time.Millisecond)
	if st, out := e.browser().tryPassword("user@example.com", strongPW); st != 200 {
		t.Errorf("sign-in refused while slow requests are open: %d %v", st, out)
	}
}

// N4: a code issued before a reset or password change can't be redeemed after it.
func TestCodeDiesWithReset(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	e.browser().signup("victim@example.com")
	attacker := e.browser()
	attacker.passwordLogin("victim@example.com", strongPW)
	a := webReq()
	u := attacker.follow(e.authorizeURL(a))
	if u.Path == "/ui/consent" {
		u = attacker.consent(u, "allow", false)
	}
	code := e.codeFrom(u, a)
	owner := e.browser()
	owner.public("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	reset := e.mail.waitFor(t, "victim@example.com", "Reset your password")
	if st, _ := owner.public("/api/v1/password/reset", map[string]any{"token": linkToken(t, reset.Body), "password": "the owner's new password"}); st != 200 {
		t.Fatal("reset")
	}
	if st, _ := e.exchange(a, code); st == 200 {
		t.Error("code issued before the reset was redeemed after it")
	}
}

func TestCodeDiesWithPasswordChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	victim := e.browser()
	victim.signup("victim@example.com")
	attacker := e.browser()
	attacker.passwordLogin("victim@example.com", strongPW)
	a := webReq()
	u := attacker.follow(e.authorizeURL(a))
	if u.Path == "/ui/consent" {
		u = attacker.consent(u, "allow", false)
	}
	code := e.codeFrom(u, a)
	csrf := account(t, victim)["csrf"].(string)
	if st, out := victim.api("POST", "/api/v1/account/password", csrf, map[string]any{"current": strongPW, "new": "a brand new password 1"}); st != 204 {
		t.Fatalf("change %d %v", st, out)
	}
	if st, _ := e.exchange(a, code); st == 200 {
		t.Error("code issued before the password change was redeemed after it")
	}
}

// N7: with unverified accounts allowed, a second factor can only be added once the
// address is confirmed, so a reset never has to remove a real user's factor.
func TestSecondFactorNeedsConfirmedAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open, require_verified_email: false}\nsmtp: {host: mail.test, from: g@example.com}\n")
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	_, out := b.api("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "user@example.com", "password": strongPW})
	b.finish(out, a)
	acsrf := account(t, b)["csrf"].(string)
	if st, out := b.api("POST", "/api/v1/account/totp", acsrf, nil); st != 403 || out["error"] != "email_unverified" {
		t.Fatalf("TOTP before confirming: %d %v", st, out)
	}
	if st, _ := b.api("POST", "/api/v1/account/email/resend", acsrf, nil); st != 204 {
		t.Fatal("resend")
	}
	m := e.mail.waitFor(t, "user@example.com", "Confirm your email")
	if st, _ := b.public("/api/v1/email/verify", map[string]any{"token": linkToken(t, m.Body), "password": strongPW}); st != 200 {
		t.Fatal("verify")
	}
	_, setup := b.api("POST", "/api/v1/account/totp", acsrf, nil)
	secret, _ := b32.DecodeString(setup["secret"].(string))
	if st, _ := b.api("POST", "/api/v1/account/totp/confirm", acsrf, map[string]any{"code": totpCode(secret, time.Now().Unix()/30)}); st != 200 {
		t.Fatal("confirm")
	}
	// A reset (now of a confirmed account) keeps the second factor.
	m2 := e.browser()
	m2.public("/api/v1/password/forgot", map[string]any{"email": "user@example.com"})
	reset := e.mail.waitFor(t, "user@example.com", "Reset your password")
	m2.public("/api/v1/password/reset", map[string]any{"token": linkToken(t, reset.Body), "password": "a new password here"})
	if _, out := e.browser().tryPassword("user@example.com", "a new password here"); out["stage"] != "mfa" {
		t.Errorf("second factor gone after the reset: %v", out)
	}
}

// N8: an unconfirmed sign-up can't stop a provider's address from following the provider.
func TestSquatterDoesNotBlockUpstreamEmail(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	signIn := func() {
		b := e.browser()
		a := webReq()
		id, _ := b.loginPage(a)
		_, ix := b.api("GET", "/api/v1/interactions/"+id, "", nil)
		e.codeFrom(b.follow(ix["providers"].([]any)[0].(map[string]any)["login_url"].(string)), a)
	}
	e.idp.setUser(fakeUser{Sub: "bob-sub", Email: "bob.old@example.com", Verified: true})
	signIn()
	sq := e.browser()
	id, csrf := sq.loginPage(webReq())
	if st, out := sq.api("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "bob.new@example.com", "password": strongPW}); st != 200 {
		t.Fatalf("signup %d %v", st, out)
	}
	e.idp.setUser(fakeUser{Sub: "bob-sub", Email: "bob.new@example.com", Verified: true})
	signIn()
	if old, _ := e.store.Users(context.Background(), "bob.old@example.com"); len(old) != 0 {
		t.Errorf("account kept the stale address: %+v", old[0])
	}
}

// N10: a reset forgets remembered consents.
func TestResetForgetsConsents(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("c@example.com")
	uid := account(t, b)["user"].(map[string]any)["id"].(string)
	ctx := context.Background()
	if err := e.store.SaveConsent(ctx, uid, "some-client", "", []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.RevokeUserGrants(ctx, uid, "password_reset"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.store.HasConsent(ctx, uid, "some-client", "", []string{"openid"}); ok {
		t.Error("consent survived")
	}
}

// N11: confirming a new account's address always takes its password, even in a browser
// signed in to that account.
func TestVerifyLinkNeedsPasswordEvenWithSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open, require_verified_email: false}\nsmtp: {host: mail.test, from: g@example.com}\n")
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	_, out := b.api("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "n@example.com", "password": strongPW})
	b.finish(out, a)
	tok := linkToken(t, e.mail.waitFor(t, "n@example.com", "Confirm your email").Body)
	if _, info := b.public("/api/v1/links/inspect", map[string]any{"token": tok}); info["confirm"] != "password" {
		t.Errorf("confirm mode %v", info["confirm"])
	}
	if st, _ := b.public("/api/v1/email/verify", map[string]any{"token": tok}); st != 401 {
		t.Errorf("verified by session alone: %d", st)
	}
}
