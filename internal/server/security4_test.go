package server

// Regression tests for the fourth security review's findings (of 6021c71). Each was a
// proof of concept that showed the weakness; here it checks the fix.

import (
	"net/http/httptest"

	"context"
	"database/sql"
	"fmt"
	"github.com/Imposter/gatehouse/internal/config"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mailsAbout(e *env, to, subject string) int {
	e.mail.mu.Lock()
	defer e.mail.mu.Unlock()
	n := 0
	for _, m := range e.mail.sent {
		if m.To == to && strings.Contains(m.Subject, subject) {
			n++
		}
	}
	return n
}

// setupTOTP signs up email from ip, turns TOTP on and returns the secret.
func setupTOTP(t *testing.T, e *env, ip, email string) []byte {
	t.Helper()
	b := e.from(ip)
	b.signup(email)
	csrf := account(t, b)["csrf"].(string)
	_, setup := b.api("POST", "/api/v1/account/totp", csrf, nil)
	secret, _ := b32.DecodeString(setup["secret"].(string))
	if st, out := b.api("POST", "/api/v1/account/totp/confirm", csrf, map[string]any{"code": totpCode(secret, time.Now().Unix()/30)}); st != 200 {
		t.Fatalf("totp confirm %d %v", st, out)
	}
	return secret
}

// F1: unsolicited mail (sign-ups with the victim's address) can't use up the allowance for
// the victim's own reset link or the lock notice.
func TestMailClassesKeepImportantMail(t *testing.T) {
	// Not parallel: it creates many accounts, and hashing their passwords would crowd
	// out the parallel tests' hash slots.
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.1").signup("victim@example.com")
	atk := e.from("203.0.113.66")
	for range 12 {
		id, csrf := atk.loginPage(webReq())
		atk.api("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "victim@example.com", "password": strongPW + " x"})
	}
	time.Sleep(200 * time.Millisecond)
	if n := mailsAbout(e, "victim@example.com", "You already have an account"); n > mailPerHour[mailUnsolicited] {
		t.Errorf("%d unsolicited notices in an hour", n)
	}
	e.from("198.51.100.1").public("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	for n := range 11 {
		for i := range 5 {
			e.from(fmt.Sprintf("10.%d.0.%d", n, i+1)).tryPassword("victim@example.com", "wrong wrong wrong")
		}
	}
	e.mail.waitFor(t, "victim@example.com", "Reset your password")
	e.mail.waitFor(t, "victim@example.com", "Too many sign-in attempts")
	if evs, _ := e.store.AuditEvents(context.Background(), "mail_dropped", 50); len(evs) == 0 {
		t.Error("dropped mail not audited")
	}
}

// F1: one network can't flood an inbox through sub-addresses.
func TestMailPerSourceBudget(t *testing.T) {
	// Not parallel: it creates many accounts, and hashing their passwords would crowd
	// out the parallel tests' hash slots.
	e := newEnv(t, accountsYAML, proxyYAML)
	atk := e.from("203.0.113.66")
	for i := range mailPerSourceHour + 10 {
		addr := fmt.Sprintf("victim+%d@example.com", i)
		e.from(fmt.Sprintf("198.51.%d.1", i)).signup(addr) // the accounts exist, made elsewhere
		atk.public("/api/v1/password/forgot", map[string]any{"email": addr})
	}
	time.Sleep(300 * time.Millisecond)
	resets := 0
	for i := range mailPerSourceHour + 10 {
		resets += mailsAbout(e, fmt.Sprintf("victim+%d@example.com", i), "Reset your password")
	}
	if resets > mailPerSourceHour {
		t.Errorf("one network caused %d reset mails in an hour", resets)
	}
}

// lockPeriodPasses ages the lock-period counts and locks as if the lock period had passed
// (the day's counts stay).
func lockPeriodPasses(t *testing.T, e *env) {
	t.Helper()
	execDB(t, e, `UPDATE login_throttle SET updated_at = updated_at - 1000,
		locked_until = CASE WHEN locked_until > 0 THEN locked_until - 1000 ELSE 0 END WHERE source NOT LIKE '%day'`)
}

// codeGuesses signs in with the password from ip and enters n wrong codes.
func codeGuesses(t *testing.T, e *env, ip, email string, n, from int) {
	t.Helper()
	atk := e.from(ip)
	id, icsrf := atk.loginPage(webReq())
	if _, out := atk.api("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": email, "password": strongPW}); out["stage"] != "mfa" {
		t.Fatal(out)
	}
	for j := range n {
		atk.api("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": fmt.Sprintf("%06d", from+j)})
	}
}

// F2, F4, review 5 G2: the owner is told when someone with the password runs out the
// second-factor budget from one address.
func TestCodeGuessingEmailsOwner(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	setupTOTP(t, e, "198.51.100.1", "mfa@example.com")
	codeGuesses(t, e, "203.0.113.66", "mfa@example.com", 6, 0) // the sixth finds the budget spent
	e.mail.waitFor(t, "mfa@example.com", "Someone has your password")
}

// Review 5, G2: guessing at exactly the budget, never tripping a lock, still gets the owner
// told once the day's wrong codes reach the alert level.
func TestCodeGuessingUnderTheLockEmailsOwner(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	setupTOTP(t, e, "198.51.100.1", "mfa5@example.com")
	for period := range 2 {
		codeGuesses(t, e, "203.0.113.66", "mfa5@example.com", 5, period*5)
		lockPeriodPasses(t, e)
	}
	if evs, _ := e.store.AuditEvents(context.Background(), "second_factor_locked", 10); len(evs) != 0 {
		t.Fatal("a lock tripped; the test means to stay under it")
	}
	e.mail.waitFor(t, "mfa5@example.com", "Someone has your password")
}

// F4: a right code among the budget never locks the second step.
func TestRightCodeAtTheLimitDoesNotLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	secret := setupTOTP(t, e, "198.51.100.1", "mfa4@example.com")
	b := e.from("198.51.100.1")
	id, icsrf := b.loginPage(webReq())
	b.api("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "mfa4@example.com", "password": strongPW})
	for j := range 4 {
		b.api("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": fmt.Sprintf("%06d", j)})
	}
	if st, out := b.api("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": totpCode(secret, time.Now().Unix()/30+1)}); st != 200 {
		t.Fatalf("fifth guess, right code: %d %v", st, out)
	}
	if n := countRows(t, e, `SELECT count(*) FROM login_throttle WHERE locked_until > ? AND source NOT LIKE '%day'`, time.Now().Unix()); n != 0 {
		t.Errorf("%d locks after a right code within the budget", n)
	}
}

// F3: a second step begun with the old password ends with a reset.
func TestResetEndsPendingSecondStep(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	secret := setupTOTP(t, e, "198.51.100.1", "mfa3@example.com")
	atk := e.from("203.0.113.66")
	id, icsrf := atk.loginPage(webReq())
	if _, out := atk.api("POST", "/api/v1/interactions/"+id+"/password", icsrf, map[string]any{"email": "mfa3@example.com", "password": strongPW}); out["stage"] != "mfa" {
		t.Fatal(out)
	}
	owner := e.from("198.51.100.1")
	owner.public("/api/v1/password/forgot", map[string]any{"email": "mfa3@example.com"})
	reset := e.mail.waitFor(t, "mfa3@example.com", "Reset your password")
	if st, out := owner.public("/api/v1/password/reset", map[string]any{"token": linkToken(t, reset.Body), "password": "the owner's new password"}); st != 200 {
		t.Fatalf("reset: %d %v", st, out)
	}
	if st, _ := atk.api("POST", "/api/v1/interactions/"+id+"/mfa", icsrf, map[string]any{"method": "totp", "code": totpCode(secret, time.Now().Unix()/30+1)}); st == 200 {
		t.Error("old-password second step completed after the reset")
	}
}

// F7: a password-less account confirms a verify link only by signing in from the link;
// a session already in the browser (perhaps planted) is not enough.
func TestPlantedSessionCannotConfirmVerifyLink(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open}\n") // no SMTP yet
	e.idp.setUser(fakeUser{Sub: "mallory-sub", Email: "mallory@evil.test", Name: "Mallory", Verified: true})
	b := e.browser()
	id, _ := b.loginPage(webReq())
	_, ix := b.api("GET", "/api/v1/interactions/"+id, "", nil)
	b.follow(ix["providers"].([]any)[0].(map[string]any)["login_url"].(string))
	csrf := account(t, b)["csrf"].(string)
	if st, out := b.api("POST", "/api/v1/account/email", csrf, map[string]any{"email": "ceo@example.com"}); st != 200 {
		t.Fatalf("email change without SMTP: %d %v", st, out)
	}
	e.gh.mailer = e.mail
	b.api("POST", "/api/v1/account/email/resend", csrf, nil)
	tok := linkToken(t, e.mail.waitFor(t, "ceo@example.com", "Confirm your email").Body)
	_, info := b.public("/api/v1/links/inspect", map[string]any{"token": tok})
	if info["confirm"] != "login" {
		t.Errorf("confirm mode %v", info["confirm"])
	}
	if st, _ := b.public("/api/v1/email/verify", map[string]any{"token": tok}); st == 200 {
		t.Error("verified by the session alone")
	}
	// Signing in from the link, as the account it is for, confirms it.
	st, out := b.public("/api/v1/email/verify/login", map[string]any{"token": tok})
	if st != 200 {
		t.Fatalf("verify/login %d %v", st, out)
	}
	u, _ := url.Parse(out["redirect"].(string)) // the sign-in page, for the link's interaction
	_, ix = b.api("GET", "/api/v1/interactions/"+u.Query().Get("i"), "", nil)
	b.follow(ix["providers"].([]any)[0].(map[string]any)["login_url"].(string))
	// Review 5, G4: the provider is asked for a fresh sign-in, so its session in this
	// browser can't stand in for the reader.
	e.idp.mu.Lock()
	prompt := e.idp.prompt
	maxAge := e.idp.maxAge
	e.idp.mu.Unlock()
	if prompt != "login" || maxAge != "0" {
		t.Errorf("provider asked with prompt %q, max_age %q", prompt, maxAge)
	}
	// The sign-in alone confirms nothing: the page names the account and waits for a click.
	if p := account(t, b)["profile"].(map[string]any); p["email_verified"] == true {
		t.Error("confirmed without a click")
	}
	_, info = b.public("/api/v1/links/inspect", map[string]any{"token": tok})
	if info["confirm"] != "session" || !strings.Contains(fmt.Sprint(info["account"]), "mallory@evil.test") {
		t.Errorf("after the sign-in: %v", info)
	}
	if st, out := b.public("/api/v1/email/verify", map[string]any{"token": tok}); st != 200 {
		t.Fatalf("confirm: %d %v", st, out)
	}
	if p := account(t, b)["profile"].(map[string]any); p["email_verified"] != true {
		t.Errorf("not confirmed after the click: %v", p)
	}
}

// F8, review 6 H4: a fresh link keeps an unconfirmed sign-up for someone confirming late,
// but links asked for again and again can't keep a squat past a hard age limit.
func TestPruneFreshLinksAndHardLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	id, csrf := b.loginPage(webReq())
	b.api("POST", "/api/v1/interactions/"+id+"/signup", csrf, map[string]any{"email": "late@example.com", "password": strongPW})
	uid := userID(t, e, "late@example.com")
	age := func(days int) {
		execDB(t, e, `UPDATE users SET created_at = created_at - ? WHERE id = ?`, days*86400, uid)
		execDB(t, e, `UPDATE email_tokens SET created_at = created_at - ?, expires_at = expires_at - ? WHERE user_id = ?`, days*86400, days*86400, uid)
	}
	prune := func() bool {
		if err := e.gh.Prune(context.Background()); err != nil {
			t.Fatal(err)
		}
		_, err := e.store.User(context.Background(), uid)
		return err == nil
	}
	age(12)
	b.public("/api/v1/password/forgot", map[string]any{"email": "late@example.com"}) // just sent
	if !prune() {
		t.Fatal("a 12-day-old sign-up with a link sent just now was pruned")
	}
	age(60)
	b.public("/api/v1/password/forgot", map[string]any{"email": "late@example.com"})
	if prune() {
		t.Error("links kept a sign-up past the hard age limit")
	}
}

// F8: clients behind NAT64 are told apart by the IPv4 address they carry.
func TestNAT64ClientsAreSeparate(t *testing.T) {
	a, b := sourceKey("64:ff9b::c000:201"), sourceKey("64:ff9b::cb00:7109")
	if a != "192.0.2.1" || b != "203.0.113.9" {
		t.Errorf("NAT64 keys %s, %s", a, b)
	}
}

// F7, review 5 G6: cookies get the __Host- prefix on HTTPS with the issuer at the root of
// its host, and keep their plain name otherwise (the prefix needs Path=/ and Secure).
func TestHostCookiePrefix(t *testing.T) {
	for issuer, want := range map[string]string{
		"https://id.example.com":   "__Host-" + cookieSession,
		"https://example.com/auth": cookieSession,
		"http://localhost:8080":    cookieSession,
	} {
		cfg, err := config.Parse([]byte("issuer: "+issuer+"\nlocal: {signup: open}\n"), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s := &Server{cfg: cfg}
		if got := s.cookieName(cookieSession); got != want {
			t.Errorf("%s: cookie %q, want %q", issuer, got, want)
		}
		rec := httptest.NewRecorder()
		s.setCookie(rec, cookieSession, "v", time.Hour)
		c := rec.Result().Cookies()[0]
		if strings.HasPrefix(c.Name, "__Host-") && (!c.Secure || c.Path != "/" || c.Domain != "") {
			t.Errorf("%s: a __Host- cookie must be Secure, Path=/ and host-only: %+v", issuer, c)
		}
	}
}

func countRows(t *testing.T, e *env, q string, args ...any) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(filepath.Dir(e.cfg.Database), "gh.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Review 5, G1 route A: requests refused by the sender's network budget don't count against
// the recipient, so the owner's own reset request still gets a link.
func TestRefusedMailDoesNotCountForRecipient(t *testing.T) {
	// Not parallel: it creates many accounts, and hashing their passwords would crowd
	// out the parallel tests' hash slots.
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.1").signup("victim@example.com")
	atk := e.from("203.0.113.66")
	for i := range mailPerSourceHour { // the attacker's own budget, spent on other accounts
		addr := fmt.Sprintf("other%d@example.com", i)
		e.from(fmt.Sprintf("198.51.%d.9", i)).signup(addr)
		atk.public("/api/v1/password/forgot", map[string]any{"email": addr})
	}
	for range mailPerHour[mailReset] { // refused for the attacker's network
		atk.public("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	}
	time.Sleep(200 * time.Millisecond)
	if n := mailsAbout(e, "victim@example.com", "Reset your password"); n != 0 {
		t.Fatalf("%d reset mails got past the attacker's network budget", n)
	}
	e.from("198.51.100.1").public("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	e.mail.waitFor(t, "victim@example.com", "Reset your password")
}

// Review 5, G1 route B: confirmation mails anyone can send to an address don't use up its
// reset links.
func TestConfirmMailDoesNotStarveReset(t *testing.T) {
	// Not parallel: it creates many accounts, and hashing their passwords would crowd
	// out the parallel tests' hash slots.
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.1").signup("victim@example.com")
	for i := range mailPerHour[mailRequested] + 2 {
		b := e.from(fmt.Sprintf("203.0.%d.1", i))
		b.signup(fmt.Sprintf("atk%d@example.com", i))
		b.api("POST", "/api/v1/account/email", account(t, b)["csrf"].(string), map[string]any{"email": "victim@example.com"})
	}
	e.from("198.51.100.1").public("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	e.mail.waitFor(t, "victim@example.com", "Reset your password")
}

// verifyByLoginSetup makes a provider account holding ceo@example.com unconfirmed (as on a
// deployment that ran without SMTP), turns SMTP on and returns the browser and the token.
func verifyByLoginSetup(t *testing.T, e *env) (*browser, string) {
	t.Helper()
	e.idp.setUser(fakeUser{Sub: "mallory-sub", Email: "mallory@evil.test", Name: "Chris E. Owner", Verified: true})
	b := e.browser()
	id, _ := b.loginPage(webReq())
	_, ix := b.api("GET", "/api/v1/interactions/"+id, "", nil)
	b.follow(ix["providers"].([]any)[0].(map[string]any)["login_url"].(string))
	csrf := account(t, b)["csrf"].(string)
	if st, out := b.api("POST", "/api/v1/account/email", csrf, map[string]any{"email": "ceo@example.com"}); st != 200 {
		t.Fatalf("email change without SMTP: %d %v", st, out)
	}
	e.gh.mailer = e.mail
	b.api("POST", "/api/v1/account/email/resend", csrf, nil)
	return b, linkToken(t, e.mail.waitFor(t, "ceo@example.com", "Confirm your email").Body)
}

// Review 6, H2: a provider that doesn't sign the person in afresh (an old auth_time)
// confirms nothing; and the page labels the account by what the provider vouches for, not
// by its self-chosen name.
func TestStaleProviderSignInConfirmsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "local: {signup: open}\n")
	b, tok := verifyByLoginSetup(t, e)
	e.idp.mu.Lock()
	e.idp.stale = true
	e.idp.mu.Unlock()
	_, out := b.public("/api/v1/email/verify/login", map[string]any{"token": tok})
	u, _ := url.Parse(out["redirect"].(string))
	_, ix := b.api("GET", "/api/v1/interactions/"+u.Query().Get("i"), "", nil)
	b.follow(ix["providers"].([]any)[0].(map[string]any)["login_url"].(string))
	if _, info := b.public("/api/v1/links/inspect", map[string]any{"token": tok}); info["confirm"] != "login" {
		t.Errorf("after a stale provider sign-in: %v", info)
	}
	if st, _ := b.public("/api/v1/email/verify", map[string]any{"token": tok}); st == 200 {
		t.Error("confirmed after a stale provider sign-in")
	}
}

// Review 6, H1: a forgot-password request the mail limits refuse makes no link, so the
// owner's working link keeps working.
func TestDroppedForgotKeepsWorkingLink(t *testing.T) {
	// Not parallel: it creates many accounts (see TestRefusedMailDoesNotCountForRecipient).
	e := newEnv(t, accountsYAML, proxyYAML)
	e.from("198.51.100.1").signup("victim@example.com")
	e.from("198.51.100.1").public("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	link := linkToken(t, e.mail.waitFor(t, "victim@example.com", "Reset your password").Body)
	atk := e.from("203.0.113.66")
	for i := range mailPerSourceHour {
		addr := fmt.Sprintf("other%d@example.com", i)
		e.from(fmt.Sprintf("198.51.%d.9", i)).signup(addr)
		atk.public("/api/v1/password/forgot", map[string]any{"email": addr})
	}
	for range 3 {
		atk.public("/api/v1/password/forgot", map[string]any{"email": "victim@example.com"})
	}
	if st, out := e.from("198.51.100.1").public("/api/v1/password/reset", map[string]any{"token": link, "password": "the owner's new password"}); st != 200 {
		t.Errorf("the owner's link after refused requests: %d %v", st, out)
	}
}

// Review 6, H3: "Someone has your password" goes out once per lock period, however many
// locks someone with the password trips.
func TestPasswordKnownOncePerPeriod(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML, proxyYAML)
	setupTOTP(t, e, "198.51.100.1", "mfa6@example.com")
	for n := range 3 {
		codeGuesses(t, e, fmt.Sprintf("203.0.113.%d", n+1), "mfa6@example.com", 6, n*6)
		lockPeriodPasses(t, e) // the throttle's period, not the notice's
	}
	e.mail.waitFor(t, "mfa6@example.com", "Someone has your password")
	time.Sleep(200 * time.Millisecond)
	if n := mailsAbout(e, "mfa6@example.com", "Someone has your password"); n != 1 {
		t.Errorf("%d notices within one lock period", n)
	}
}
