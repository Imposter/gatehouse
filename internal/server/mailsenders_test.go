package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Imposter/gatehouse/internal/mail"
)

// The fake SendGrid API's view of a message: what the real API reads.
type fakeSGMessage struct {
	Personalizations []struct {
		To []struct {
			Email string `json:"email"`
		} `json:"to"`
	} `json:"personalizations"`
	From struct {
		Email string `json:"email"`
	} `json:"from"`
	Subject string `json:"subject"`
	Content []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"content"`
	TrackingSettings struct {
		ClickTracking struct {
			Enable bool `json:"enable"`
		} `json:"click_tracking"`
	} `json:"tracking_settings"`
}

// fakeSendGrid is SendGrid's Mail Send API. It hands each accepted message to the test
// mailer, so tests read SendGrid's mail the same way as SMTP's.
type fakeSendGrid struct {
	srv     *httptest.Server
	tracked atomic.Int32 // messages sent with click tracking on
}

func newFakeSendGrid(t *testing.T, m *fakeMailer) *fakeSendGrid {
	f := &fakeSendGrid{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/mail/send" || r.Header.Get("Authorization") != "Bearer test-sendgrid-key" {
			http.Error(w, `{"errors":[{"message":"unauthorized"}]}`, 401)
			return
		}
		var msg fakeSGMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil || len(msg.Personalizations) != 1 || len(msg.Personalizations[0].To) != 1 {
			http.Error(w, `{"errors":[{"message":"bad request"}]}`, 400)
			return
		}
		if msg.TrackingSettings.ClickTracking.Enable {
			f.tracked.Add(1)
		}
		var out mail.Message
		out.Subject = msg.Subject
		for _, c := range msg.Content {
			switch c.Type {
			case "text/plain":
				out.Text = c.Value
			case "text/html":
				out.HTML = c.Value
			}
		}
		m.Send(context.Background(), msg.Personalizations[0].To[0].Email, out)
		w.WriteHeader(202)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

const sendGridYAML = `
local: {signup: open}
sendgrid: {api_key: test-sendgrid-key, from: "Gatehouse <gatehouse@example.com>"}
`

// With sendgrid instead of smtp, account mail goes through SendGrid's API: links work,
// and tracking is off so they aren't rewritten.
func TestSendGridMail(t *testing.T) {
	t.Parallel()
	e := newEnv(t, sendGridYAML)
	b := e.browser()
	b.signup("sam@example.com")
	other := e.browser()
	if st, _ := other.send("/api/v1/password/forgot", map[string]any{"email": "sam@example.com"}); st != 200 {
		t.Fatal("forgot")
	}
	m := e.mail.waitFor(t, "sam@example.com", "Reset your password")
	if m.HTML == "" {
		t.Error("no HTML part")
	}
	if st, _ := other.send("/api/v1/password/reset", map[string]any{"token": linkToken(t, m.Body), "password": "new long password here"}); st != 200 {
		t.Fatal("reset")
	}
	e.mail.waitFor(t, "sam@example.com", "password was changed")
	if n := e.sendgrid.tracked.Load(); n != 0 {
		t.Errorf("%d messages sent with click tracking", n)
	}
}

// The settings view never shows the SendGrid key.
func TestSendGridKeyRedacted(t *testing.T) {
	if !secretKey.MatchString("api_key") {
		t.Error("sendgrid.api_key is shown in the settings view")
	}
}

// The fake Twilio Email API's view of a message.
type fakeTEMessage struct {
	From struct {
		Address string `json:"address"`
		Name    string `json:"name"`
	} `json:"from"`
	To []struct {
		Address string `json:"address"`
	} `json:"to"`
	Content struct {
		Subject string `json:"subject"`
		HTML    string `json:"html"`
		Text    string `json:"text"`
	} `json:"content"`
}

// fakeTwilioEmail is the Twilio Email API. Like the real one, it renders the content as
// Liquid, reduced to what Gatehouse sends: the output of a quoted string ("{{ '{' }}"); any
// other "{{" or "{%" fails the test, since it would run as a template at Twilio.
func newFakeTwilioEmail(t *testing.T, m *fakeMailer) *httptest.Server {
	render := func(s string) string {
		out := strings.ReplaceAll(s, "{{ '{' }}", "\x00")
		if strings.Contains(out, "{{") || strings.Contains(out, "{%") {
			t.Errorf("unescaped Liquid sent to Twilio: %q", s)
		}
		return strings.ReplaceAll(out, "\x00", "{")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); r.URL.Path != "/v1/Emails" || !ok || u != fakeTwilioKeySID || p != "test-twilio-secret" {
			http.Error(w, `{"message":"unauthorized"}`, 401)
			return
		}
		var msg fakeTEMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil || len(msg.To) != 1 || msg.From.Name == "" || msg.Content.HTML == "" {
			http.Error(w, `{"message":"bad request"}`, 400)
			return
		}
		m.Send(context.Background(), msg.To[0].Address, mail.Message{Subject: render(msg.Content.Subject), Text: render(msg.Content.Text), HTML: render(msg.Content.HTML)})
		w.WriteHeader(202)
		io.WriteString(w, `{"operationId":"comms_operation_01h9krwprkeee8fzqspvwy6nq8"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fakeTwilioKeySID is an API key SID of zeros (built, so no SID-shaped string is in the source).
var fakeTwilioKeySID = "SK" + strings.Repeat("0", 32)

var twilioEmailYAML = `
local: {signup: open}
twilio_email: {api_key_sid: ` + fakeTwilioKeySID + `, api_key_secret: test-twilio-secret, from: "Gatehouse <gatehouse@example.com>"}
`

// rpNameYAML gives the realm a name with Liquid in it (it is in every email's subject and
// footer).
const rpNameYAML = `
passkeys: {rp_name: "Acme {{ 7 | times: 6 }} {% raw %}"}
`

// With twilio_email, account mail goes through the Twilio Email API, and a display name
// with Liquid in it arrives as written.
func TestTwilioEmailMail(t *testing.T) {
	t.Parallel()
	e := newEnv(t, twilioEmailYAML, rpNameYAML)
	b := e.browser()
	b.signup("sam@example.com")
	other := e.browser()
	if st, _ := other.send("/api/v1/password/forgot", map[string]any{"email": "sam@example.com"}); st != 200 {
		t.Fatal("forgot")
	}
	m := e.mail.waitFor(t, "sam@example.com", "Reset your password")
	if m.HTML == "" {
		t.Error("no HTML part")
	}
	if want := "Acme {{ 7 | times: 6 }} {% raw %}"; !strings.Contains(m.Subject, want) || !strings.Contains(m.Body, want) {
		t.Errorf("the realm's name was changed on the way: %q", m.Subject)
	}
	if st, _ := other.send("/api/v1/password/reset", map[string]any{"token": linkToken(t, m.Body), "password": "new long password here"}); st != 200 {
		t.Fatal("reset")
	}
	e.mail.waitFor(t, "sam@example.com", "password was changed")
}
