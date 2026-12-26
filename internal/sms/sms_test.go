package sms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
)

// recorder is a provider's far end: it keeps the last request and answers with status.
type recorder struct {
	srv         *httptest.Server
	path, user  string
	pass, ctype string
	sig         string
	form        url.Values
	body        []byte
	status      int
	answer      string
}

func newRecorder(t *testing.T) *recorder {
	r := &recorder{status: 201}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.path, r.ctype, r.sig = q.URL.Path, q.Header.Get("Content-Type"), q.Header.Get("Gatehouse-Signature")
		r.user, r.pass, _ = q.BasicAuth()
		r.body, _ = io.ReadAll(q.Body)
		r.form, _ = url.ParseQuery(string(r.body))
		w.WriteHeader(r.status)
		io.WriteString(w, r.answer)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func twilioCfg(provider string) *config.SMS {
	return &config.SMS{Provider: provider, Twilio: config.Twilio{
		AccountSID: "AC" + strings.Repeat("0", 32), AuthToken: "test-token",
		VerifyServiceSID: "VA" + strings.Repeat("0", 32), From: "+15550001111",
	}}
}

// An API key signs the request in place of the auth token; the account stays in the URL.
func TestTwilioAPIKey(t *testing.T) {
	r := newRecorder(t)
	c := twilioCfg(config.SMSTwilio)
	c.Twilio.AuthToken, c.Twilio.APIKeySID, c.Twilio.APIKeySecret = "", "SK"+strings.Repeat("1", 32), "key-secret"
	if err := New(c, r.srv.URL, r.srv.Client()).Send(context.Background(), Message{To: "+15552223333", Text: "x"}); err != nil {
		t.Fatal(err)
	}
	if r.path != "/2010-04-01/Accounts/"+c.Twilio.AccountSID+"/Messages.json" || r.user != c.Twilio.APIKeySID || r.pass != "key-secret" {
		t.Errorf("request: %s as %s", r.path, r.user)
	}
}

func TestNew(t *testing.T) {
	if New(&config.SMS{}, "", http.DefaultClient) != nil {
		t.Error("a provider with sms off")
	}
	for p, want := range map[string]bool{config.SMSTwilio: false, config.SMSTwilioVerify: true, config.SMSWebhook: false} {
		if got := New(&config.SMS{Provider: p}, "", http.DefaultClient); got == nil || got.OwnCodes() != want {
			t.Errorf("%s: %T", p, got)
		}
	}
}

func TestTwilio(t *testing.T) {
	r := newRecorder(t)
	c := twilioCfg(config.SMSTwilio)
	p := New(c, r.srv.URL, r.srv.Client())
	ctx := context.Background()
	if err := p.Send(ctx, Message{To: "+15552223333", Text: "Your code is 123456", Code: "123456", Locale: "en"}); err != nil {
		t.Fatal(err)
	}
	if r.path != "/2010-04-01/Accounts/"+c.Twilio.AccountSID+"/Messages.json" || r.user != c.Twilio.AccountSID || r.pass != "test-token" ||
		r.ctype != "application/x-www-form-urlencoded" || r.form.Get("To") != "+15552223333" || r.form.Get("Body") != "Your code is 123456" ||
		r.form.Get("From") != "+15550001111" || r.form.Has("MessagingServiceSid") {
		t.Errorf("request: %s %v", r.path, r.form)
	}
	c.Twilio.MessagingServiceSID = "MG" + strings.Repeat("0", 32)
	if err := p.Send(ctx, Message{To: "+15552223333", Text: "x"}); err != nil || r.form.Has("From") || r.form.Get("MessagingServiceSid") != c.Twilio.MessagingServiceSID {
		t.Errorf("messaging service: %v %v", err, r.form)
	}
	r.status = 400
	if err := p.Send(ctx, Message{To: "+15552223333", Text: "x"}); !errors.Is(err, ErrRefused) {
		t.Errorf("400: %v", err)
	}
	if _, err := p.Check(ctx, "+15552223333", "123456"); err == nil {
		t.Error("twilio messaging checked a code")
	}
}

func TestTwilioVerify(t *testing.T) {
	r := newRecorder(t)
	c := twilioCfg(config.SMSTwilioVerify)
	p := New(c, r.srv.URL, r.srv.Client())
	ctx := context.Background()
	if err := p.Send(ctx, Message{To: "+15552223333", Text: "ignored", Code: "ignored", Locale: "pt-BR"}); err != nil {
		t.Fatal(err)
	}
	svc := "/v2/Services/" + c.Twilio.VerifyServiceSID
	if r.path != svc+"/Verifications" || r.form.Get("To") != "+15552223333" || r.form.Get("Channel") != "sms" || r.form.Get("Locale") != "pt-br" || r.form.Has("Body") {
		t.Errorf("send: %s %v", r.path, r.form)
	}
	r.status, r.answer = 200, `{"status":"approved"}`
	if ok, err := p.Check(ctx, "+15552223333", "123456"); !ok || err != nil || r.path != svc+"/VerificationCheck" || r.form.Get("Code") != "123456" {
		t.Errorf("check: %v %v %s %v", ok, err, r.path, r.form)
	}
	r.answer = `{"status":"pending"}`
	if ok, err := p.Check(ctx, "+15552223333", "000000"); ok || err != nil {
		t.Errorf("wrong code: %v %v", ok, err)
	}
	r.status, r.answer = 404, ""
	if ok, err := p.Check(ctx, "+15552223333", "123456"); ok || err != nil {
		t.Errorf("no pending verification: %v %v", ok, err)
	}
	r.status = 500
	if _, err := p.Check(ctx, "+15552223333", "123456"); !errors.Is(err, ErrRefused) {
		t.Errorf("500: %v", err)
	}
	for tag, want := range map[string]string{"en": "en", "de": "de", "pt-BR": "pt-br", "zh-Hans": "zh", "sr-Latn": ""} {
		if got := verifyLocale(tag); got != want {
			t.Errorf("locale %s: %q", tag, got)
		}
	}
}

func TestWebhook(t *testing.T) {
	r := newRecorder(t)
	r.status = 204
	p := New(&config.SMS{Provider: config.SMSWebhook, Webhook: config.SMSHook{URL: r.srv.URL + "/hook", Secret: "hook-secret"}}, "", r.srv.Client())
	if err := p.Send(context.Background(), Message{To: "+15552223333", Text: "Your code is 123456", Code: "123456", Locale: "de"}); err != nil {
		t.Fatal(err)
	}
	var m WebhookMessage
	if err := json.Unmarshal(r.body, &m); err != nil || m != (WebhookMessage{To: "+15552223333", Message: "Your code is 123456", Code: "123456", Locale: "de"}) || r.path != "/hook" || r.ctype != "application/json" {
		t.Errorf("message: %v %+v %s", err, m, r.path)
	}
	// The signature covers the time and the body.
	ts, _, _ := strings.Cut(strings.TrimPrefix(r.sig, "t="), ",")
	n, _ := strconv.ParseInt(ts, 10, 64)
	if r.sig != Signature("hook-secret", n, r.body) || r.sig == Signature("other", n, r.body) || r.sig == Signature("hook-secret", n+1, r.body) {
		t.Errorf("signature: %s", r.sig)
	}
	r.status = 500
	if err := p.Send(context.Background(), Message{To: "+15552223333", Text: "x"}); !errors.Is(err, ErrRefused) {
		t.Errorf("500: %v", err)
	}
}
