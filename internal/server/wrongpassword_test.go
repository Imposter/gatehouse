package server

import (
	"context"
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

// waitText waits for a text to `to` that contains `part` (notices are sent in the background).
func (f *fakeSMS) waitText(t *testing.T, to, part string) string {
	t.Helper()
	for range 200 {
		f.mu.Lock()
		for _, x := range f.texts {
			if x.To == to && strings.Contains(x.Body, part) {
				f.mu.Unlock()
				return x.Body
			}
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no text to %s with %q", to, part)
	return ""
}

func (f *fakeSMS) countTo(to string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, x := range f.texts {
		if x.To == to {
			n++
		}
	}
	return n
}

// With notify_sms, the wrong-password and lockout notices also go to the account's verified
// number, once a period like the emails, and never to a number that isn't verified.
func TestTextNotices(t *testing.T) {
	t.Parallel()
	e := newEnv(t, smsTwilioYAML+"passwords: {wrong_password: {notify_user: true, notify_sms: true, notify_every: 5m}}\nlockout: {max_failures: 3, notify_sms: true}\n")
	tok := e.browser().signup("lee@example.com")
	uid := idtClaims(t, tok.IDToken).Subject
	const phone = "+14155550142"
	if err := e.gh.store.SetPhone(context.Background(), uid, phone, true); err != nil {
		t.Fatal(err)
	}
	e.passwordTry("lee@example.com", "wrong wrong wrong")
	if body := e.sms.waitText(t, phone, "wrong password"); !strings.Contains(body, "127.0.0.1") || strings.Contains(body, "wrong wrong wrong") {
		t.Errorf("the wrong-password text: %q", body)
	}
	e.mail.waitFor(t, "lee@example.com", "wrong password was entered")
	// The third failure locks the account: a lock text, and no second wrong-password text.
	e.passwordTry("lee@example.com", "wrong wrong wrong")
	e.passwordTry("lee@example.com", "wrong wrong wrong")
	if body := e.sms.waitText(t, phone, "locked"); !strings.Contains(body, "15 minutes") {
		t.Errorf("the lock text: %q", body)
	}
	time.Sleep(200 * time.Millisecond)
	if n := e.sms.countTo(phone); n != 2 {
		t.Errorf("texts: %d", n)
	}
	if n := e.auditCount("sms_sent", uid); n != 2 {
		t.Errorf("sms_sent events: %d", n)
	}

	// A number that isn't verified gets nothing; the email still goes.
	tok = e.browser().signup("max@example.com")
	uid2 := idtClaims(t, tok.IDToken).Subject
	if err := e.gh.store.SetPhone(context.Background(), uid2, "+14155550143", false); err != nil {
		t.Fatal(err)
	}
	e.passwordTry("max@example.com", "wrong wrong wrong")
	e.mail.waitFor(t, "max@example.com", "wrong password was entered")
	time.Sleep(200 * time.Millisecond)
	if n := e.sms.countTo("+14155550143"); n != 0 {
		t.Errorf("texts to an unverified number: %d", n)
	}
}
