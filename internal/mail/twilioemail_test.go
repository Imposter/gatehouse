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

func TestTwilioEmail(t *testing.T) {
	var got teRequest
	var user, pass, path, ctype string
	status, answer := http.StatusAccepted, `{"operationId":"comms_operation_01h9krwprkeee8fzqspvwy6nq8"}`
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		user, pass, _ = r.BasicAuth()
		path, ctype = r.URL.Path, r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		got = teRequest{}
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields() // only fields the API documents
		if err := dec.Decode(&got); err != nil {
			t.Errorf("body: %v", err)
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	cfg := &config.TwilioEmail{APIKeySID: "SK" + strings.Repeat("0", 32), APIKeySecret: "test-secret", From: "Gatehouse <id@example.com>"}
	te := NewTwilioEmail(cfg, srv.URL, srv.Client())
	ctx := context.Background()

	if err := te.Send(ctx, "lee@example.com", Message{Subject: "Hello", Text: "plain https://id.example.com/x", HTML: "<p>html</p>"}); err != nil {
		t.Fatal(err)
	}
	if user != cfg.APIKeySID || pass != "test-secret" || path != "/v1/Emails" || ctype != "application/json" {
		t.Errorf("request: %q %q %q %q", user, pass, path, ctype)
	}
	if got.From != (teAddress{Address: "id@example.com", Name: "Gatehouse"}) || len(got.To) != 1 || got.To[0].Address != "lee@example.com" ||
		got.Content != (teContent{Subject: "Hello", HTML: "<p>html</p>", Text: "plain https://id.example.com/x"}) {
		t.Errorf("message: %+v", got)
	}

	// Text only: the API requires HTML, so the text goes in escaped.
	if err := te.Send(ctx, "lee@example.com", Message{Subject: "Hi", Text: "a < b"}); err != nil || got.Content.HTML != "<pre>a &lt; b</pre>" {
		t.Errorf("text only: %v %+v", err, got.Content)
	}

	// Liquid in what users wrote is not run.
	if err := te.Send(ctx, "lee@example.com", Message{Subject: "Hi {{ name }}", Text: "{% if x %}", HTML: "<p>{{x}}</p>"}); err != nil {
		t.Fatal(err)
	}
	if c := got.Content; c.Subject != "Hi {{ '{' }}{{ '{' }} name }}" || c.Text != "{{ '{' }}% if x %}" || c.HTML != "<p>{{ '{' }}{{ '{' }}x}}</p>" {
		t.Errorf("liquid: %+v", c)
	}

	// A refused message, or a 500 (which Twilio says not to retry), is permanent; wrong
	// credentials, a rate limit or an outage are not.
	status, answer = http.StatusBadRequest, `{"message":"Invalid request","errors":[{"path":"to[0].address","message":"must be an email"}]}`
	err := te.Send(ctx, "lee@example.com", Message{Subject: "x", Text: "x"})
	if !Permanent(err) || !strings.Contains(err.Error(), "to[0].address: must be an email") {
		t.Errorf("400: %v", err)
	}
	for _, code := range []int{413, 500} {
		status, answer = code, ""
		if err := te.Send(ctx, "lee@example.com", Message{Subject: "x", Text: "x"}); !Permanent(err) {
			t.Errorf("%d: %v", code, err)
		}
	}
	for _, code := range []int{401, 403, 404, 429, 503} {
		status, answer = code, "not json"
		if err := te.Send(ctx, "lee@example.com", Message{Subject: "x", Text: "x"}); err == nil || Permanent(err) {
			t.Errorf("%d: %v", code, err)
		}
	}

	// A bad address never reaches the API.
	before := calls
	if err := te.Send(ctx, "not an address\r\n", Message{Subject: "x", Text: "x"}); !Permanent(err) || calls != before {
		t.Errorf("bad address: %v", err)
	}
}

func TestLiquidLiteral(t *testing.T) {
	for in, want := range map[string]string{
		"plain":   "plain",
		"}} %} }": "}} %} }",
		"{":       "{{ '{' }}",
		"{%raw%}": "{{ '{' }}%raw%}",
		"a{{b}}c": "a{{ '{' }}{{ '{' }}b}}c",
	} {
		if got := liquidLiteral(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
