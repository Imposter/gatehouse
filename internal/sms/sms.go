// Package sms sends Gatehouse's one-time codes by text message: through Twilio Programmable
// Messaging, Twilio Verify (which makes and checks the codes itself), or a webhook of your own.
package sms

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

	"github.com/Imposter/gatehouse/internal/config"
)

// Message is one text message: Text, which holds Code, for To (E.164). Locale is the
// catalog tag the text is in ("pt-BR").
type Message struct {
	To, Text, Code, Locale string
}

// Provider sends text messages.
type Provider interface {
	// Send delivers m. A provider that makes its own codes (OwnCodes) sends its own message
	// and ignores m.Text and m.Code.
	Send(ctx context.Context, m Message) error
	// OwnCodes reports whether the provider makes and checks the codes itself.
	OwnCodes() bool
	// Check asks the provider whether code is the one it sent to phone (OwnCodes only).
	Check(ctx context.Context, phone, code string) (bool, error)
}

// ErrRefused is a message the provider answered with an error status.
var ErrRefused = errors.New("the text message provider refused the message")

// New returns the configured provider, or nil when sms is off. baseURL, when set, replaces
// https://api.twilio.com and https://verify.twilio.com (tests). client should time out and
// not follow redirects.
func New(c *config.SMS, baseURL string, client *http.Client) Provider {
	api, verify := "https://api.twilio.com", "https://verify.twilio.com"
	if baseURL != "" {
		api, verify = strings.TrimSuffix(baseURL, "/"), strings.TrimSuffix(baseURL, "/")
	}
	switch c.Provider {
	case config.SMSTwilio:
		return &Twilio{c: &c.Twilio, base: api, http: client}
	case config.SMSTwilioVerify:
		return &TwilioVerify{c: &c.Twilio, base: verify, http: client}
	case config.SMSWebhook:
		return &Webhook{c: &c.Webhook, http: client}
	}
	return nil
}

// twilioPost posts a form with the API key, or else the account's auth token, and decodes a JSON answer into out.
func twilioPost(ctx context.Context, client *http.Client, c *config.Twilio, endpoint string, form url.Values, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	if c.APIKeySID != "" {
		req.SetBasicAuth(c.APIKeySID, c.APIKeySecret) // the account stays in the URL
	} else {
		req.SetBasicAuth(c.AccountSID, c.AuthToken)
	}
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

// Twilio sends through Programmable Messaging; Gatehouse makes and checks the codes.
type Twilio struct {
	c    *config.Twilio
	base string
	http *http.Client
}

func (t *Twilio) OwnCodes() bool { return false }

func (t *Twilio) Check(context.Context, string, string) (bool, error) {
	return false, errors.New("twilio messaging doesn't check codes")
}

func (t *Twilio) Send(ctx context.Context, m Message) error {
	form := url.Values{"To": {m.To}, "Body": {m.Text}}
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
		return fmt.Errorf("%w (HTTP %d)", ErrRefused, status)
	}
	return nil
}

// TwilioVerify sends through Twilio Verify, which makes and checks the codes.
type TwilioVerify struct {
	c    *config.Twilio
	base string
	http *http.Client
}

// verification is the part of a Verify answer that matters here.
type verification struct {
	Status string `json:"status"`
}

func (t *TwilioVerify) OwnCodes() bool { return true }

func (t *TwilioVerify) service() string {
	return t.base + "/v2/Services/" + url.PathEscape(t.c.VerifyServiceSID)
}

func (t *TwilioVerify) Send(ctx context.Context, m Message) error {
	form := url.Values{"To": {m.To}, "Channel": {"sms"}}
	if l := verifyLocale(m.Locale); l != "" {
		form.Set("Locale", l)
	}
	status, err := twilioPost(ctx, t.http, t.c, t.service()+"/Verifications", form, nil)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("%w (HTTP %d)", ErrRefused, status)
	}
	return nil
}

func (t *TwilioVerify) Check(ctx context.Context, phone, code string) (bool, error) {
	var v verification
	status, err := twilioPost(ctx, t.http, t.c, t.service()+"/VerificationCheck", url.Values{"To": {phone}, "Code": {code}}, &v)
	if err != nil {
		return false, err
	}
	switch {
	case status == http.StatusNotFound: // no pending verification: expired, used or never sent
		return false, nil
	case status/100 != 2:
		return false, fmt.Errorf("%w (HTTP %d)", ErrRefused, status)
	}
	return v.Status == "approved", nil
}

// verifyLocale maps a catalog tag to a Verify locale ("pt-BR" to "pt-br", "zh-Hans" to "zh").
func verifyLocale(tag string) string {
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

// Webhook posts each message as JSON to a URL of your own, signed (see Signature).
type Webhook struct {
	c    *config.SMSHook
	http *http.Client
}

// WebhookMessage is what the webhook receives.
type WebhookMessage struct {
	To      string `json:"to"`
	Message string `json:"message"`
	Code    string `json:"code"`
	Locale  string `json:"locale,omitempty"`
}

func (h *Webhook) OwnCodes() bool { return false }

func (h *Webhook) Check(context.Context, string, string) (bool, error) {
	return false, errors.New("webhooks don't check codes")
}

// Signature signs a webhook body: "t=<unix time>,v1=<hex HMAC-SHA256 of t.body>", sent in
// the Gatehouse-Signature header.
func Signature(secret string, t int64, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(t, 10) + "."))
	m.Write(body)
	return "t=" + strconv.FormatInt(t, 10) + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func (h *Webhook) Send(ctx context.Context, m Message) error {
	body, err := json.Marshal(WebhookMessage{To: m.To, Message: m.Text, Code: m.Code, Locale: m.Locale})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Gatehouse-Signature", Signature(h.c.Secret, time.Now().Unix(), body))
	resp, err := h.http.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%w (HTTP %d)", ErrRefused, resp.StatusCode)
	}
	return nil
}
