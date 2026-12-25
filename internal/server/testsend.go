package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/sms"
	"github.com/Imposter/gatehouse/internal/store"
)

// Test messages: an email or a text message sent now, through the realm's provider, so an
// operator can see the provider's answer (the console's "Send a test" and `gatehouse mail
// test` / `gatehouse sms test`). They don't go through the mail outbox: the point is the
// provider's answer, not delivery later.

var (
	// ErrNoMailer: the realm sends no email (no smtp, sendgrid or twilio_email).
	ErrNoMailer = errors.New("email is off: configure smtp, sendgrid or twilio_email")
	// ErrNoSMS: the realm sends no text messages (no sms.provider).
	ErrNoSMS = errors.New("text messages are off: configure sms.provider")
	// ErrBadRecipient: not an email address, or not an E.164 number sms allows.
	ErrBadRecipient = errors.New("not a recipient this can be sent to")
	// ErrTestLimit: the hour's test messages are used up.
	ErrTestLimit = errors.New("too many test messages this hour")
)

// testsPerHour and testsPerDay bound the test messages of a realm (each kind), against a
// console session used to send mail or texts to anyone.
const testsPerHour, testsPerDay = 10, 50

// SendResult is what a test send did: the provider it went through, and its error if it
// failed.
type SendResult struct {
	Provider string `json:"provider"`
	// Error is the provider's answer to a send that failed.
	Error string `json:"failure,omitempty"`
}

// MailProvider is the provider the realm's email goes through ("" if email is off).
func (s *Server) MailProvider() string {
	cfg := s.cfg()
	switch {
	case s.mailer == nil:
		return ""
	case cfg.SMTP.Enabled():
		return "smtp"
	case cfg.SendGrid.Enabled():
		return "sendgrid"
	case cfg.TwilioEmail.Enabled():
		return "twilio_email"
	}
	return "mailer"
}

// SendTestMail emails to now. An error means nothing was sent (ErrNoMailer, ErrBadRecipient,
// ErrTestLimit); a provider that refused is in the result. by is who asked, for the audit log.
func (s *Server) SendTestMail(ctx context.Context, to, by string) (*SendResult, error) {
	if s.mailer == nil {
		return nil, ErrNoMailer
	}
	to = strings.TrimSpace(to)
	if !mail.ValidAddress(to) {
		return nil, ErrBadRecipient
	}
	if !s.allowTest(ctx, "mail") {
		return nil, ErrTestLimit
	}
	m := s.mailText(nil, nil)
	msg := s.compose(letter{
		text:    m,
		Subject: m.T("mail.test.subject"),
		Intro:   m.T("mail.test.intro", "provider", s.MailProvider()),
	})
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailSendTimeout)
	defer cancel()
	res := &SendResult{Provider: s.MailProvider()}
	event := "mail_test_sent"
	if err := s.mailer.Send(sctx, to, msg); err != nil {
		res.Error, event = err.Error(), "mail_test_failed"
	}
	s.auditCtx(ctx, store.AuditEvent{Event: event, Detail: testDetail(by, res, to)})
	return res, nil
}

// SendTestSMS texts phone (E.164, under sms.allowed_prefixes) now; as SendTestMail. A
// provider that makes its own codes (twilio_verify) sends its own message with a code
// nobody needs.
func (s *Server) SendTestSMS(ctx context.Context, phone, by string) (*SendResult, error) {
	cfg := &s.cfg().SMS
	if s.sms == nil {
		return nil, ErrNoSMS
	}
	phone = strings.TrimSpace(phone)
	if !config.E164.MatchString(phone) || !cfg.PhoneAllowed(phone) {
		return nil, ErrBadRecipient
	}
	if !s.allowTest(ctx, "sms") {
		return nil, ErrTestLimit
	}
	// A test counts towards the number's and the realm's limits as a code would.
	l := cfg.Limits
	hour := limits.Window{Keys: []string{"num:" + phone}, Limits: []int{l.PerNumberPerHour}, Window: time.Hour}
	day := limits.Window{Keys: []string{"num:" + phone, "realm:" + s.cfg().RealmID()}, Limits: []int{l.PerNumberPerDay, l.DailyCap}, Window: 24 * time.Hour}
	if !s.allowSMS(ctx, hour, day) {
		return nil, ErrTestLimit
	}
	m := s.mailText(nil, nil)
	code := newDigits(cfg.CodeLength)
	text := m.T("mail.sms.test", "name", s.cfg().Passkeys.RPName)
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.Timeout.D())
	defer cancel()
	res := &SendResult{Provider: cfg.Provider}
	event := "sms_test_sent"
	if err := s.sms.Send(sctx, sms.Message{To: phone, Text: text, Code: code, Locale: m.cat.Tag}); err != nil {
		res.Error, event = err.Error(), "sms_test_failed"
	}
	s.auditCtx(ctx, store.AuditEvent{Event: event, Detail: testDetail(by, res, maskPhone(phone))})
	return res, nil
}

func testDetail(by string, res *SendResult, to string) map[string]any {
	d := map[string]any{"by": by, "provider": res.Provider, "to": to}
	if res.Error != "" {
		d["reason"] = res.Error
	}
	return d
}

// allowTest counts one test message of kind for the realm, within testsPerHour and testsPerDay.
func (s *Server) allowTest(ctx context.Context, kind string) bool {
	k := []string{"test:" + kind + ":" + s.cfg().RealmID()}
	return s.allowSMS(ctx, limits.Window{Keys: k, Limits: []int{testsPerHour}, Window: time.Hour}, limits.Window{Keys: k, Limits: []int{testsPerDay}, Window: 24 * time.Hour})
}

// ---- admin API -----------------------------------------------------------------------------

type testSendRequest struct {
	To string `json:"to"`
}

func (s *Server) adminTestMail(w http.ResponseWriter, r *http.Request) {
	s.adminTestSend(w, r, s.SendTestMail)
}

func (s *Server) adminTestSMS(w http.ResponseWriter, r *http.Request) {
	s.adminTestSend(w, r, s.SendTestSMS)
}

// adminTestSend answers 200 with the result (a provider's refusal included: the send was
// tried), or why nothing was tried.
func (s *Server) adminTestSend(w http.ResponseWriter, r *http.Request, send func(context.Context, string, string) (*SendResult, error)) {
	var req testSendRequest
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := send(r.Context(), req.To, adminBy(r))
	switch {
	case errors.Is(err, ErrNoMailer), errors.Is(err, ErrNoSMS):
		writeJSON(w, http.StatusConflict, apiError{Error: "not_configured"})
	case errors.Is(err, ErrBadRecipient):
		writeJSON(w, http.StatusBadRequest, apiError{Error: "bad_recipient"})
	case errors.Is(err, ErrTestLimit):
		writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
	default:
		writeJSON(w, http.StatusOK, res)
	}
}
