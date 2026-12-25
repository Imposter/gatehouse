package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/otp"
)

const lockoutYAML = accountsYAML + "lockout: {max_failures: 4, window: 15m, duration: 15m}\n"

// adminPost calls the admin API.
func (e *env) adminPost(path string) int {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.issuer+path, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// passwordTry is one password sign-in from a fresh browser.
func (e *env) passwordTry(email, pw string) (int, reply) {
	nb := e.browser()
	id, csrf := nb.loginPage(webReq())
	return nb.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": email, "password": pw})
}

func (e *env) auditCount(event, userID string) int {
	e.t.Helper()
	evs, err := e.store.AuditEvents(e.ctx(), event, 100)
	if err != nil {
		e.t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if ev.UserID == userID {
			n++
		}
	}
	return n
}

func TestAccountLockout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, lockoutYAML)
	tok := e.browser().signup("lee@example.com")
	uid := idtClaims(t, tok.IDToken).Subject
	for range 4 {
		if st, out := e.passwordTry("lee@example.com", "wrong wrong wrong"); st != 401 || out.Error != "invalid_credentials" {
			t.Fatalf("wrong password: %d %v", st, out)
		}
	}
	mail := e.mail.waitFor(t, "lee@example.com", "locked for now")
	if !strings.Contains(mail.Body, "15 minutes") || !strings.Contains(mail.Body, "/ui/forgot") {
		t.Errorf("lock notice: %s", mail.Body)
	}
	if n := e.auditCount("account_locked_out", uid); n != 1 {
		t.Errorf("account_locked_out events: %d", n)
	}
	if until, _ := e.store.LockedOut(e.ctx(), uid); until < time.Now().Add(14*time.Minute).Unix() {
		t.Errorf("locked until %d", until)
	}
	// Locked: the right password answers exactly like a wrong one, and like an address
	// without an account.
	locked, _ := e.passwordTry("lee@example.com", strongPW)
	_, nobody := e.passwordTry("nobody@example.com", strongPW)
	if st, out := e.passwordTry("lee@example.com", strongPW); st != locked || st != 401 || out.Error != nobody.Error {
		t.Errorf("locked account: %d %v (unknown account: %v)", st, out, nobody)
	}
	// Failures while locked aren't counted again, and don't send more mail.
	if n := e.mail.countTo("lee@example.com"); n != 2 { // confirmation, lock notice
		t.Errorf("mails: %d", n)
	}

	// An admin unlocks it.
	if st := e.adminPost("/admin/api/v1/users/" + uid + "/unlock"); st != 204 {
		t.Fatalf("unlock: %d", st)
	}
	if st := e.adminPost("/admin/api/v1/users/no-such-user/unlock"); st != 404 {
		t.Errorf("unlock unknown user: %d", st)
	}
	if n := e.auditCount("account_unlocked", uid); n != 1 {
		t.Errorf("account_unlocked events: %d", n)
	}
	e.browser().passwordLogin("lee@example.com", strongPW)
}

// Wrong second-factor codes count toward the same lockout as wrong passwords.
func TestLockoutCountsCodes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, lockoutYAML)
	b := e.browser()
	tok := b.signup("tia@example.com")
	uid := idtClaims(t, tok.IDToken).Subject
	csrf := account(t, b).CSRF
	_, out := b.call("POST", "/api/v1/account/totp", csrf, nil)
	secret, _ := otp.Decode(as[totpSetup](out).Secret)
	if st, _ := b.call("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": otp.Code(secret, time.Now().Unix()/30)}); st != 200 {
		t.Fatal("totp confirm")
	}
	e.passwordTry("tia@example.com", "not the password") // 1
	nb := e.browser()
	id, icsrf := nb.loginPage(webReq())
	if _, out := nb.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "tia@example.com", "password": strongPW}); out.Stage != "mfa" {
		t.Fatalf("expected mfa: %v", out)
	}
	for range 3 { // 2, 3, 4
		if st, _ := nb.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": "000000"}); st != 401 {
			t.Fatalf("wrong code: %d", st)
		}
	}
	if until, _ := e.store.LockedOut(e.ctx(), uid); until == 0 {
		t.Fatal("not locked after wrong codes")
	}
	// Even the right code is refused now (this caller knows the password, so it may know).
	if st, out := nb.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": otp.Code(secret, time.Now().Unix()/30+1)}); st != 429 || out.Error != "locked" {
		t.Errorf("right code while locked: %d %v", st, out)
	}
	// The owner's reset link ends the lock.
	other := e.browser()
	other.send("/api/v1/password/forgot", map[string]any{"email": "tia@example.com"})
	link := linkToken(t, e.mail.waitFor(t, "tia@example.com", "Reset your password").Body)
	if st, out := other.send("/api/v1/password/reset", map[string]any{"token": link, "password": "a new long passphrase"}); st != 200 {
		t.Fatalf("reset: %d %v", st, out)
	}
	if until, _ := e.store.LockedOut(e.ctx(), uid); until != 0 {
		t.Error("still locked after a reset")
	}
}

// Without lockout configured, nothing locks the account itself (the per-network throttle
// still applies).
func TestNoLockoutByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	tok := e.browser().signup("max@example.com")
	uid := idtClaims(t, tok.IDToken).Subject
	for range 4 {
		e.passwordTry("max@example.com", "wrong wrong wrong")
	}
	if until, _ := e.store.LockedOut(e.ctx(), uid); until != 0 {
		t.Error("locked without lockout configured")
	}
	if n := e.auditCount("account_locked_out", uid); n != 0 {
		t.Errorf("lockout events: %d", n)
	}
}
