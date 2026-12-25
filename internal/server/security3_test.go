package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/otp"
	"github.com/Imposter/gatehouse/internal/password"
	"github.com/Imposter/gatehouse/internal/store"
)

// Regression tests for the third security review (of 69c6269): each is the review's
// attack or failure, asserting that it no longer happens.

// R1: a reset forgets known networks, so whoever had the old password can't use the
// networks they signed in from to get past the account-wide pause.
func TestResetForgetsKnownNetworks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.1").signup("owner@example.com")
	// The attacker has the password and signs in from a few networks.
	for i := range 3 {
		if st, _ := e.from(fmt.Sprintf("192.0.2.%d", i+1)).tryPassword("owner@example.com", strongPW); st != 200 {
			t.Fatal("attacker sign-in")
		}
	}
	owner := e.from("198.51.100.1")
	owner.send("/api/v1/password/forgot", map[string]any{"email": "owner@example.com"})
	reset := e.mail.waitFor(t, "owner@example.com", "Reset your password")
	if st, _ := owner.send("/api/v1/password/reset", map[string]any{"token": linkToken(t, reset.Body), "password": "the owner's new password"}); st != 200 {
		t.Fatal("reset")
	}
	// Pause the account from elsewhere, then guess from the formerly known networks.
	for n := range 10 {
		for i := range 5 {
			e.from(fmt.Sprintf("10.%d.0.%d", n, i+1)).tryPassword("owner@example.com", "wrong wrong wrong")
		}
	}
	uid := userID(t, e, "owner@example.com")
	before := failed(t, e, uid, "password")
	for i := range 3 {
		for range 5 {
			e.from(fmt.Sprintf("192.0.2.%d", i+1)).tryPassword("owner@example.com", "another guess here")
		}
	}
	if n := failed(t, e, uid, "password") - before; n > 0 {
		t.Errorf("%d guesses checked during the pause from networks known before the reset", n)
	}
}

// R1: second-factor codes get one budget per account; networks the user signed in from
// don't add to it.
func TestKnownNetworksDoNotAddCodeGuesses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	b := e.from("198.51.100.1")
	b.signup("mfa@example.com")
	csrf := account(t, b).CSRF
	_, setup := b.call("POST", "/api/v1/account/totp", csrf, nil)
	secret, _ := otp.Decode(as[totpSetup](setup).Secret)
	b.call("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": otp.Code(secret, time.Now().Unix()/30)})
	for i := range 3 { // networks the user (or someone with the password) signed in from
		e.gh.store.SignedInFrom(context.Background(), userID(t, e, "mfa@example.com"), fmt.Sprintf("192.0.2.%d", i+1), false, false)
	}
	checked := 0
	for i := range 3 {
		atk := e.from(fmt.Sprintf("192.0.2.%d", i+1))
		id, icsrf := atk.loginPage(webReq())
		if _, out := atk.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "mfa@example.com", "password": strongPW}); out.Stage != "mfa" {
			t.Fatal(out)
		}
		for j := range 5 {
			if st, _ := atk.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": fmt.Sprintf("%06d", i*5+j)}); st == 401 {
				checked++
			}
		}
	}
	if checked > 5 {
		t.Errorf("%d code guesses checked from known networks; the budget is 5", checked)
	}
}

// R2: pruning leaves invited users and accounts in use alone, and still removes sign-ups
// that were never usable.
func TestPruneKeepsUsableAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open}\nsmtp: {host: mail.test, from: g@example.com}\n")
	ctx := context.Background()
	invited, _, _, err := e.gh.Invite(ctx, "new@example.com", "New Person")
	if err != nil {
		t.Fatal(err)
	}
	// A sign-up that never confirmed and never signed in.
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "ghost@example.com", "password": strongPW})
	ghost := userID(t, e, "ghost@example.com")
	// An account that signed in while unverified accounts could (state from before SMTP).
	active, err := e.store.CreateLocalUser(ctx, "active@example.com", "", false)
	if err != nil {
		t.Fatal(err)
	}
	e.store.LoginSucceeded(ctx, active.ID)
	execDB(t, e, `UPDATE users SET created_at = created_at - 10*86400`) // past max(link_ttl, invite_ttl) + 1d
	execDB(t, e, `UPDATE email_tokens SET expires_at = expires_at - 10*86400 WHERE user_id = ?`, ghost)
	if err := e.gh.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*store.User{invited, active} {
		if _, err := e.store.User(ctx, u.ID); err != nil {
			t.Errorf("%s pruned", u.Email)
		}
	}
	if _, err := e.store.User(ctx, ghost); err == nil {
		t.Error("never-usable sign-up kept")
	}
}

// R3: a provider account stays verified when its address hasn't changed, even if another
// account has confirmed the same address.
func TestProviderAccountKeepsVerifiedAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	e.browser().signup("alice@example.com") // a confirmed password account with the address
	signIn := func() *browser {
		b := e.browser()
		a := webReq()
		id, _ := b.loginPage(a)
		_, ix := b.interaction(id)
		e.codeFrom(b.follow(ix.Providers[0].LoginURL), a)
		return b
	}
	signIn()
	b := signIn()
	if p := account(t, b).Profile; !p.EmailVerified {
		t.Errorf("provider account demoted: %v", p)
	}
}

// R4: being turned away for lack of a hash slot isn't a wrong guess. (Not parallel: it
// takes every hash slot.)
func TestBusyAnswersDoNotCount(t *testing.T) {
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.7").signup("user@example.com")
	var held []func()
	for range password.Slots {
		release, err := password.Acquire(e.ctx(), "")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	var wg sync.WaitGroup
	var busy atomic.Int64
	for range 5 {
		b := e.from("203.0.113.9")
		id, csrf := b.loginPage(webReq())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "user@example.com", "password": strongPW}); st == 429 {
				busy.Add(1)
			}
		}()
	}
	wg.Wait()
	for _, release := range held {
		release()
	}
	if busy.Load() != 5 {
		t.Fatalf("%d busy answers", busy.Load())
	}
	if st, out := e.from("203.0.113.9").tryPassword("user@example.com", strongPW); st != 200 {
		t.Errorf("right password refused after busy answers: %d %v", st, out)
	}
}

// R5: one network can't hold more than a few unused registrations.
func TestDCRUnusedPerNetwork(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "dcr: {enabled: true}\n")
	created := 0
	for range 8 {
		res, err := http.Post(e.issuer+"/register", "application/json", strings.NewReader(`{"redirect_uris":["http://127.0.0.1/cb"]}`))
		if err == nil && res.StatusCode == 201 {
			created++
		}
	}
	if created != 5 {
		t.Errorf("%d unused clients from one network", created)
	}
}

// R6: IPv4 neighbours don't share a sign-in allowance.
func TestIPv4NeighboursNotShared(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.7").signup("user@example.com")
	e.gh.limits["login"].PerMinute = 20
	for n := range 4 {
		for h := range 4 {
			c := &http.Client{Transport: xff{fmt.Sprintf("100.64.%d.%d", n, h+1), http.DefaultTransport}}
			for range 20 {
				res, err := c.Post(e.issuer+"/api/v1/password/forgot", "application/json", strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
			}
		}
	}
	if st, out := e.from("100.64.200.9").tryPassword("user@example.com", strongPW); st != 200 {
		t.Errorf("another address in the /16 refused: %d %v", st, out)
	}
}

// R7: right codes don't use up the code budget.
func TestRightCodesDoNotLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	b := e.from("198.51.100.1")
	b.signup("tia@example.com")
	csrf := account(t, b).CSRF
	_, setup := b.call("POST", "/api/v1/account/totp", csrf, nil)
	secret, _ := otp.Decode(as[totpSetup](setup).Secret)
	_, out := b.call("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": otp.Code(secret, time.Now().Unix()/30)})
	codes := *as[apiRecoveryCodes](out).RecoveryCodes
	mfa := func(ip, code string) int {
		c := e.from(ip)
		id, icsrf := c.loginPage(webReq())
		if _, out := c.call("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "tia@example.com", "password": strongPW}); out.Stage != "mfa" {
			t.Fatal(out)
		}
		st, _ := c.call("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "recovery", "code": code})
		return st
	}
	for i := range 5 {
		if st := mfa("198.51.100.1", codes[i]); st != 200 {
			t.Fatalf("sign-in %d: %d", i, st)
		}
	}
	if st := mfa("203.0.113.5", codes[5]); st != 200 {
		t.Errorf("sixth right code, new network: %d", st)
	}
}

// R8, F2: guessing slowly enough never to lock still gets the owner told, once a day
// (a fixed window), and again the next day.
func TestSlowGuessingAlerts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	b.signup("quiet@example.com")
	uid := account(t, b).User.ID
	ctx := context.Background()
	alerts := 0
	for range 60 {
		alert, err := e.store.RecordFailure(ctx, uid, store.ThrottlePassword, 50)
		if err != nil {
			t.Fatal(err)
		}
		if alert {
			alerts++
		}
	}
	if alerts != 1 {
		t.Errorf("%d alerts for 60 failures in a day (alert at 50)", alerts)
	}
	// The next day's window starts afresh, even though guessing never stopped.
	execDB(t, e, `UPDATE login_throttle SET locked_until = ? WHERE user_id = ? AND source = 'day'`, time.Now().Unix()-1, uid)
	for range 50 {
		if alert, _ := e.store.RecordFailure(ctx, uid, store.ThrottlePassword, 50); alert {
			alerts++
		}
	}
	if alerts != 2 {
		t.Errorf("%d alerts after a second day of guessing", alerts)
	}
}

// R9: without SMTP, second factors can be added (no address can be confirmed).
func TestNoSMTPAllowsSecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open}\n")
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	_, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "solo@example.com", "password": strongPW})
	b.finish(out, a)
	if st, out := b.call("POST", "/api/v1/account/totp", account(t, b).CSRF, nil); st != 200 {
		t.Errorf("TOTP without SMTP: %d %v", st, out)
	}
}

// R11: one address gets a bounded number of emails, whoever asks.
func TestMailPerRecipientLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open, require_verified_email: false}\nsmtp: {host: mail.test, from: g@example.com}\n")
	b := e.browser()
	a := webReq()
	id, csrf := b.loginPage(a)
	_, out := b.call("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "victim@example.com", "password": strongPW})
	b.finish(out, a)
	acsrf := account(t, b).CSRF
	for range 20 {
		b.call("POST", "/api/v1/account/email/resend", acsrf, nil)
	}
	time.Sleep(300 * time.Millisecond)
	if n := e.mail.countTo("victim@example.com"); n > mailPerHour[mailRequested]+1 { // the links, plus the welcome confirmation
		t.Errorf("%d emails to one address", n)
	}
}

func userID(t *testing.T, e *env, email string) string {
	t.Helper()
	us, err := e.store.Users(context.Background(), email)
	if err != nil || len(us) == 0 {
		t.Fatalf("no user %s", email)
	}
	return us[0].ID
}

// failed counts login_failed audit events for a user with the given reason.
func failed(t *testing.T, e *env, uid, reason string) int {
	t.Helper()
	evs, err := e.store.AuditEvents(context.Background(), "login_failed", 5000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if ev.UserID == uid && fmt.Sprint(ev.Detail["reason"]) == reason {
			n++
		}
	}
	return n
}

var _ = json.Marshal
