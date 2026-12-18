package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestWrongPasswordNotice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"passwords: {wrong_password: {notify_user: true}}\n")
	tok := e.browser().signup("kim@example.com")
	uid := idtClaims(t, tok.IDToken).Subject
	if st, _ := e.passwordTry("kim@example.com", "wrong wrong wrong"); st != 401 {
		t.Fatalf("wrong password: %d", st)
	}
	mail := e.mail.waitFor(t, "kim@example.com", "wrong password was entered")
	if !strings.Contains(mail.Body, "127.0.0.1") || !strings.Contains(mail.Body, "/ui/forgot") {
		t.Errorf("notice: %s", mail.Body)
	}
	if strings.Contains(mail.Body, "wrong wrong wrong") {
		t.Error("the notice repeats the password that was tried")
	}
	if n := e.auditCount("wrong_password_notified", uid); n != 1 {
		t.Errorf("wrong_password_notified events: %d", n)
	}
	// More wrong passwords within the hour send nothing more.
	for range 3 {
		e.passwordTry("kim@example.com", "still wrong still wrong")
	}
	// The right password and an address with no account send nothing.
	e.passwordTry("kim@example.com", strongPW)
	e.passwordTry("nobody@example.com", "wrong wrong wrong")
	time.Sleep(200 * time.Millisecond)
	if n := e.mail.countTo("kim@example.com"); n != 2 { // confirmation, one notice
		t.Errorf("mails: %d", n)
	}
	if n := e.mail.countTo("nobody@example.com"); n != 0 {
		t.Errorf("mail to an address with no account: %d", n)
	}
}

func TestWrongPasswordNoticeOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	tok := e.browser().signup("jo@example.com")
	uid := idtClaims(t, tok.IDToken).Subject
	e.passwordTry("jo@example.com", "wrong wrong wrong")
	time.Sleep(200 * time.Millisecond)
	if n := e.mail.countTo("jo@example.com"); n != 1 { // confirmation only
		t.Errorf("mails: %d", n)
	}
	if n := e.auditCount("wrong_password_notified", uid); n != 0 {
		t.Errorf("wrong_password_notified events: %d", n)
	}
}

// A wrong password that locks the account sends the lock notice, not a second email.
func TestWrongPasswordNoticeYieldToLockout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"passwords: {wrong_password: {notify_user: true, notify_every: 5m}}\nlockout: {max_failures: 3}\n")
	e.browser().signup("ash@example.com")
	for range 3 {
		e.passwordTry("ash@example.com", "wrong wrong wrong")
	}
	e.mail.waitFor(t, "ash@example.com", "locked for now")
	time.Sleep(200 * time.Millisecond)
	if n := e.mail.countTo("ash@example.com"); n != 3 { // confirmation, first wrong password, lock
		t.Errorf("mails: %d", n)
	}
}

// local.notify_user: false keeps the throttle's own emails (the pause for new networks, the
// day's many-failures alert) from the owner; the pause itself still works and is audited,
// and a wrong-password email, when on, still goes.
func TestThrottleNoticesOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, `
local: {signup: open, max_failed_logins: 3, notify_user: false}
smtp: {host: mail.test, from: "Gatehouse <gatehouse@example.com>"}
passwords: {wrong_password: {notify_user: true}}
`, proxyYAML)
	tok := e.from("198.51.100.1").signup("sam@example.com")
	uid := idtClaims(t, tok.IDToken).Subject
	for n := range 11 {
		for i := range 3 {
			e.from(fmt.Sprintf("10.%d.0.%d", n, i+1)).tryPassword("sam@example.com", "wrong wrong wrong")
		}
	}
	e.mail.waitFor(t, "sam@example.com", "wrong password was entered")
	time.Sleep(200 * time.Millisecond)
	if n := mailsAbout(e, "sam@example.com", "Too many sign-in attempts") + mailsAbout(e, "sam@example.com", "Many failed sign-in attempts"); n != 0 {
		t.Errorf("throttle emails with notify_user off: %d", n)
	}
	if n := e.auditCount("account_locked", uid); n == 0 {
		t.Error("the pause wasn't audited")
	}
	if st, _ := e.from("10.99.0.1").tryPassword("sam@example.com", strongPW); st != 401 {
		t.Errorf("a new network signed in while paused: %d", st)
	}
}
