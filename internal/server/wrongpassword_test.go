package server

import (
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
