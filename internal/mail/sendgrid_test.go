package mail

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
)

func TestSendGrid(t *testing.T) {
	var got sgMessage
	var auth, path string
	status, answer := http.StatusAccepted, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		b, _ := io.ReadAll(r.Body)
		got = sgMessage{}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Errorf("body: %v", err)
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	cfg := &config.SendGrid{APIKey: "SG.test-key", From: "Gatehouse <id@example.com>", Region: "global"}
	sg := NewSendGrid(cfg, srv.URL, srv.Client())
	ctx := context.Background()

	if err := sg.Send(ctx, "lee@example.com", Message{Subject: "Hello", Text: "plain https://id.example.com/x", HTML: "<p>html</p>"}); err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer SG.test-key" || path != "/v3/mail/send" {
		t.Errorf("request: %q %q", auth, path)
	}
	if len(got.Personalizations) != 1 || got.Personalizations[0].To[0].Email != "lee@example.com" ||
		got.From != (sgAddress{Email: "id@example.com", Name: "Gatehouse"}) || got.Subject != "Hello" {
		t.Errorf("message: %+v", got)
	}
	if len(got.Content) != 2 || got.Content[0].Type != "text/plain" || got.Content[1].Type != "text/html" {
		t.Errorf("content: %+v", got.Content)
	}
	// Link tracking would route one-time links through SendGrid: it must be off.
	if tr := got.TrackingSettings; tr.ClickTracking.Enable || tr.ClickTracking.EnableText || tr.OpenTracking.Enable {
		t.Errorf("tracking: %+v", tr)
	}

	// Text only: one part.
	if err := sg.Send(ctx, "lee@example.com", Message{Subject: "Hi", Text: "plain"}); err != nil || len(got.Content) != 1 {
		t.Errorf("text only: %v %+v", err, got.Content)
	}

	// A refused message is permanent; a wrong key, a rate limit or an outage is not.
	status, answer = http.StatusBadRequest, `{"errors":[{"message":"Does not contain a valid address.","field":"personalizations.0.to.0.email"}]}`
	err := sg.Send(ctx, "lee@example.com", Message{Subject: "x", Text: "x"})
	if !Permanent(err) || !strings.Contains(err.Error(), "valid address") {
		t.Errorf("400: %v", err)
	}
	for _, st := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError} {
		status, answer = st, ""
		if err := sg.Send(ctx, "lee@example.com", Message{Subject: "x", Text: "x"}); err == nil || Permanent(err) {
			t.Errorf("%d: %v", st, err)
		}
	}

	// A malformed recipient is refused without a call.
	path = ""
	if err := sg.Send(ctx, "lee@example.com\r\nBcc: x@example.com", Message{}); !Permanent(err) || path != "" {
		t.Errorf("bad address: %v (called %q)", err, path)
	}
}

func TestSendGridRegion(t *testing.T) {
	if b := NewSendGrid(&config.SendGrid{Region: "eu"}, "", http.DefaultClient).base; b != "https://api.eu.sendgrid.com" {
		t.Errorf("eu: %s", b)
	}
	if b := NewSendGrid(&config.SendGrid{Region: "global"}, "", http.DefaultClient).base; b != "https://api.sendgrid.com" {
		t.Errorf("global: %s", b)
	}
}
