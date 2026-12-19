package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/mail"
)

type failingMailer struct{}

func (failingMailer) Send(context.Context, string, mail.Message) error {
	return errors.New("535 authentication failed")
}

// An admin sends a test email and a test text message now, and sees the provider's answer.
func TestTestSend(t *testing.T) {
	e := newEnv(t, smsTwilioYAML)
	var res SendResult
	e.mustAdmin(http.StatusOK, "POST", "/mail/test", map[string]string{"to": "ops@example.com"}).into(&res)
	if res.Provider != "smtp" || res.Error != "" {
		t.Fatalf("mail: %+v", res)
	}
	if m := e.mail.waitFor(t, "ops@example.com", "Test email"); !strings.Contains(m.Body, "sent through smtp") {
		t.Errorf("the test email: %+v", m)
	}
	before := e.sms.count()
	e.mustAdmin(http.StatusOK, "POST", "/sms/test", map[string]string{"to": "+14155550123"}).into(&res)
	if res.Provider != "twilio" || res.Error != "" || e.sms.count() != before+1 {
		t.Fatalf("sms: %+v (%d texts)", res, e.sms.count()-before)
	}

	// Not a recipient: nothing is sent.
	for path, to := range map[string]string{"/mail/test": "not an address", "/sms/test": "+19005550123"} {
		if st, out := e.admin("POST", path, map[string]string{"to": to}); st != http.StatusBadRequest || out.Error != "bad_recipient" {
			t.Errorf("%s %q: %d %v", path, to, st, out)
		}
	}

	// A provider's refusal is the answer, and the audit log has it.
	e.gh.mailer = failingMailer{}
	e.mustAdmin(http.StatusOK, "POST", "/mail/test", map[string]string{"to": "ops@example.com"}).into(&res)
	if !strings.Contains(res.Error, "535") {
		t.Errorf("a refusal: %+v", res)
	}
	events, err := e.gh.store.AuditEvents(context.Background(), "mail_test_failed", 10)
	if err != nil || len(events) != 1 || !strings.Contains(events[0].Detail["reason"].(string), "535") {
		t.Errorf("the audit log: %v %+v", err, events)
	}

	// At most testsPerHour of each kind.
	n := 0
	for range testsPerHour + 1 {
		if st, _ := e.admin("POST", "/mail/test", map[string]string{"to": "ops@example.com"}); st == http.StatusTooManyRequests {
			break
		}
		n++
	}
	if n+2 != testsPerHour { // two sent above
		t.Errorf("%d more tests went out", n)
	}
}

// Without a provider, nothing to test.
func TestTestSendOff(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/mail/test", "/sms/test"} {
		if st, out := e.admin("POST", path, map[string]string{"to": "ops@example.com"}); st != http.StatusConflict || out.Error != "not_configured" {
			t.Errorf("%s: %d %v", path, st, out)
		}
	}
}
