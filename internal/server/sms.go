package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/telemetry"
)

// One-time codes by text message (the sms section): a second factor, and the check that a
// phone number added on the account page is the person's. The code is stored like an
// emailed one (bound to what it is for, an HMAC, five guesses); with Twilio Verify, Twilio
// makes and checks the code and the stored row only binds and counts the guesses.

// smsProvider sends text messages.
type smsProvider interface {
	// send delivers text, which holds code, to phone. A provider that makes its own codes
	// (ownCodes) sends its own message, and is given no code.
	send(ctx context.Context, phone, text, code, locale string) error
	// ownCodes reports whether the provider makes and checks the codes itself.
	ownCodes() bool
	// check asks the provider whether code is the one it sent to phone (ownCodes only).
	check(ctx context.Context, phone, code string) (bool, error)
}

func newSMSProvider(c *config.SMS, baseURL string, tp trace.TracerProvider) smsProvider {
	client := telemetry.Client(&http.Client{Timeout: c.Timeout.D() + time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}, tp, "sms")
	api, verify := "https://api.twilio.com", "https://verify.twilio.com"
	if baseURL != "" {
		api, verify = baseURL, baseURL
	}
	switch c.Provider {
	case config.SMSTwilio:
		return &twilioMessaging{c: &c.Twilio, base: api, http: client}
	case config.SMSTwilioVerify:
		return &twilioVerify{c: &c.Twilio, base: verify, http: client}
	case config.SMSWebhook:
		return &smsWebhook{c: &c.Webhook, http: client}
	}
	return nil
}

var errSMSProvider = errors.New("the text message provider refused the message")

// twilioPost posts a form with the account's credentials and decodes a JSON answer into out.
func twilioPost(ctx context.Context, client *http.Client, c *config.Twilio, endpoint string, form url.Values, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(c.AccountSID, c.AuthToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 == 2 && out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

type twilioMessaging struct {
	c    *config.Twilio
	base string
	http *http.Client
}

func (t *twilioMessaging) ownCodes() bool { return false }

func (t *twilioMessaging) check(context.Context, string, string) (bool, error) {
	return false, errors.New("twilio messaging doesn't check codes")
}

func (t *twilioMessaging) send(ctx context.Context, phone, text, _, _ string) error {
	form := url.Values{"To": {phone}, "Body": {text}}
	if t.c.MessagingServiceSID != "" {
		form.Set("MessagingServiceSid", t.c.MessagingServiceSID)
	} else {
		form.Set("From", t.c.From)
	}
	status, err := twilioPost(ctx, t.http, t.c, t.base+"/2010-04-01/Accounts/"+url.PathEscape(t.c.AccountSID)+"/Messages.json", form, nil)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("%w (HTTP %d)", errSMSProvider, status)
	}
	return nil
}

type twilioVerify struct {
	c    *config.Twilio
	base string
	http *http.Client
}

// twilioVerification is the part of a Verify answer that matters here.
type twilioVerification struct {
	Status string `json:"status"`
}

func (t *twilioVerify) ownCodes() bool { return true }

func (t *twilioVerify) service() string {
	return t.base + "/v2/Services/" + url.PathEscape(t.c.VerifyServiceSID)
}

func (t *twilioVerify) send(ctx context.Context, phone, _, _, locale string) error {
	form := url.Values{"To": {phone}, "Channel": {"sms"}}
	if l := twilioLocale(locale); l != "" {
		form.Set("Locale", l)
	}
	status, err := twilioPost(ctx, t.http, t.c, t.service()+"/Verifications", form, nil)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("%w (HTTP %d)", errSMSProvider, status)
	}
	return nil
}

func (t *twilioVerify) check(ctx context.Context, phone, code string) (bool, error) {
	var v twilioVerification
	status, err := twilioPost(ctx, t.http, t.c, t.service()+"/VerificationCheck", url.Values{"To": {phone}, "Code": {code}}, &v)
	if err != nil {
		return false, err
	}
	switch {
	case status == http.StatusNotFound: // no pending verification: expired, used or never sent
		return false, nil
	case status/100 != 2:
		return false, fmt.Errorf("%w (HTTP %d)", errSMSProvider, status)
	}
	return v.Status == "approved", nil
}

// twilioLocale maps a catalog tag to a Verify locale ("pt-BR" to "pt-br", "zh-Hans" to "zh").
func twilioLocale(tag string) string {
	switch tag {
	case "pt-BR":
		return "pt-br"
	case "zh-Hans":
		return "zh"
	}
	if len(tag) == 2 {
		return tag
	}
	return ""
}

type smsWebhook struct {
	c    *config.SMSHook
	http *http.Client
}

// smsWebhookMessage is what the webhook receives.
type smsWebhookMessage struct {
	To      string `json:"to"`
	Message string `json:"message"`
	Code    string `json:"code"`
	Locale  string `json:"locale,omitempty"`
}

func (h *smsWebhook) ownCodes() bool { return false }

func (h *smsWebhook) check(context.Context, string, string) (bool, error) {
	return false, errors.New("webhooks don't check codes")
}

// smsSignature signs a webhook body: "t=<unix time>,v1=<hex HMAC-SHA256 of t.body>".
func smsSignature(secret string, t int64, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(t, 10) + "."))
	m.Write(body)
	return "t=" + strconv.FormatInt(t, 10) + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func (h *smsWebhook) send(ctx context.Context, phone, text, code, locale string) error {
	body, err := json.Marshal(smsWebhookMessage{To: phone, Message: text, Code: code, Locale: locale})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Gatehouse-Signature", smsSignature(h.c.Secret, time.Now().Unix(), body))
	resp, err := h.http.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%w (HTTP %d)", errSMSProvider, resp.StatusCode)
	}
	return nil
}

// ---- sending and checking codes ------------------------------------------------------------

// smsSecondFactor reports whether u can take a second step by text message.
func (s *Server) smsSecondFactor(u *store.User) bool {
	return s.cfg().SMSSecondFactor() && s.sms != nil && u.PhoneVerified && u.Phone != "" && s.cfg().SMS.PhoneAllowed(u.Phone)
}

func userPhone(u *store.User) string { return u.Phone }

// normPhone takes the spaces, dashes, dots and brackets people type out of a number.
func normPhone(p string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '.', '(', ')':
			return -1
		}
		return r
	}, strings.TrimSpace(p))
}

// maskPhone keeps a number's country code and last two digits, for logs and audit events.
func maskPhone(p string) string {
	if len(p) < 6 {
		return "+…"
	}
	return p[:3] + strings.Repeat("•", len(p)-5) + p[len(p)-2:]
}

// sendSMSCode makes a code for key, stores it and texts it to phone. It writes the error
// answer itself and returns false if nothing was sent. purpose names the message
// (mail.sms.<purpose>).
func (s *Server) sendSMSCode(w http.ResponseWriter, r *http.Request, key string, u *store.User, phone, purpose string) bool {
	cfg := &s.cfg().SMS
	if s.sms == nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return false
	}
	if !config.E164.MatchString(phone) || !cfg.PhoneAllowed(phone) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "phone_not_allowed"})
		return false
	}
	ctx := r.Context()
	l := cfg.Limits
	hour := quotaWindow{
		keys:   []string{"num:" + phone, "src:" + sourceKey(ipFrom(ctx))},
		limits: []int{l.PerNumberPerHour, l.PerNetworkPerHour},
		window: time.Hour,
	}
	day := quotaWindow{
		keys:   []string{"num:" + phone, "acct:" + s.cfg().RealmID() + ":" + u.ID, "realm:" + s.cfg().RealmID()},
		limits: []int{l.PerNumberPerDay, l.PerAccountPerDay, l.DailyCap},
		window: 24 * time.Hour,
	}
	if !s.allowSMS(ctx, hour, day) {
		s.log.Warn("text message dropped: limit reached", "purpose", purpose)
		s.audit(r, store.AuditEvent{Event: "sms_dropped", UserID: u.ID, Detail: map[string]any{"purpose": purpose, "to": maskPhone(phone)}})
		writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
		return false
	}
	code := newDigits(cfg.CodeLength)
	hash := s.codeHash(key, code)
	if s.sms.ownCodes() {
		// The provider makes the code; the stored one is random and never sent, so only the
		// provider's check can pass.
		hash, code = s.codeHash(key, newDigits(16)), ""
	}
	if err := s.store.PutLoginCode(ctx, &store.LoginCode{Key: key, UserID: u.ID, Target: phone, CodeHash: hash}, cfg.CodeTTL.D(), 0); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return false
	}
	m := s.mailText(r, u)
	text := m.T("mail.sms."+purpose, "code", code, "duration", m.duration(cfg.CodeTTL.D()))
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.Timeout.D())
	defer cancel()
	if err := s.sms.send(sctx, phone, text, code, m.cat.Tag); err != nil {
		s.log.Warn("text message not sent", "err", err)
		s.store.DeleteLoginCode(ctx, key)
		s.audit(r, store.AuditEvent{Event: "sms_failed", UserID: u.ID, Detail: map[string]any{"purpose": purpose, "to": maskPhone(phone)}})
		writeJSON(w, http.StatusBadGateway, apiError{Error: "sms_failed"})
		return false
	}
	s.audit(r, store.AuditEvent{Event: "sms_sent", UserID: u.ID, Detail: map[string]any{"purpose": purpose, "to": maskPhone(phone)}})
	return true
}

// checkCode uses up one guess at the code stored under key for userID, and returns the
// code's row if the guess was right (the code is then used). A code sent by text message
// through a provider that makes its own is checked with the provider.
func (s *Server) checkCode(ctx context.Context, key, userID, typed string) (*store.LoginCode, bool) {
	c, err := s.store.TryLoginCode(ctx, key, maxCodeAttempts)
	if err != nil || c.UserID != userID {
		return nil, false
	}
	ok := false
	if strings.HasPrefix(c.Target, "+") && s.sms != nil && s.sms.ownCodes() {
		typed = strings.NewReplacer(" ", "", "-", "").Replace(typed)
		if len(typed) >= 4 && len(typed) <= 10 && strings.Trim(typed, "0123456789") == "" {
			cctx, cancel := context.WithTimeout(ctx, s.cfg().SMS.Timeout.D())
			ok, err = s.sms.check(cctx, c.Target, typed)
			cancel()
			if err != nil {
				s.log.Warn("text message code not checked", "err", err)
			}
		}
	} else {
		ok = s.codeMatches(c, typed)
	}
	if !ok {
		return nil, false
	}
	if used, err := s.store.UseLoginCode(ctx, c.Key); err != nil || !used {
		return nil, false
	}
	return c, true
}
