package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/mail"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
)

// TwilioEmail sends mail through the Twilio Email API (POST https://comms.twilio.com/v1/Emails).
type TwilioEmail struct {
	cfg  *config.TwilioEmail
	base string
	http *http.Client
}

const twilioEmailBase = "https://comms.twilio.com"

// NewTwilioEmail sends through the API, or through base when it is set (tests). client
// should time out (twilio_email.timeout) and not follow redirects.
func NewTwilioEmail(cfg *config.TwilioEmail, base string, client *http.Client) *TwilioEmail {
	if base == "" {
		base = twilioEmailBase
	}
	return &TwilioEmail{cfg: cfg, base: strings.TrimSuffix(base, "/"), http: client}
}

type teAddress struct {
	Address string `json:"address"`
	Name    string `json:"name,omitempty"`
}

type teContent struct {
	Subject string `json:"subject"`
	HTML    string `json:"html"`
	Text    string `json:"text"`
}

type teRequest struct {
	From    teAddress   `json:"from"`
	To      []teAddress `json:"to"`
	Content teContent   `json:"content"`
}

// teError is what an error response may hold. The API's error body isn't documented in
// detail, so both a single message and a list are read.
type teError struct {
	Message string `json:"message"`
	Detail  string `json:"detail"`
	Errors  []struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
		Path    string `json:"path"`
		Field   string `json:"field"`
	} `json:"errors"`
}

// liquidLiteral makes s come out of Liquid as itself. The API renders the subject and both
// bodies as Liquid templates, with no way to turn that off, and Gatehouse's mail holds
// text that users chose (a display name, an organization's name): a "{{ ... }}" or
// "{% ... %}" there would otherwise be run. Every tag and output starts with "{", so each
// "{" becomes the output of a Liquid string holding it, and what's left can't open a tag.
func liquidLiteral(s string) string {
	if !strings.Contains(s, "{") {
		return s
	}
	return strings.ReplaceAll(s, "{", "{{ '{' }}")
}

func (t *TwilioEmail) Send(ctx context.Context, to string, msg Message) error {
	if _, err := mail.ParseAddress(to); err != nil || strings.ContainsAny(to, "\r\n") {
		return fmt.Errorf("%w: bad address", ErrRejected)
	}
	from, err := mail.ParseAddress(t.cfg.From)
	if err != nil {
		return fmt.Errorf("twilio_email.from: %w", err)
	}
	body := msg.HTML
	if body == "" { // the API requires an HTML body
		body = "<pre>" + html.EscapeString(msg.Text) + "</pre>"
	}
	req := teRequest{
		From: teAddress{Address: from.Address, Name: from.Name},
		To:   []teAddress{{Address: to}},
		Content: teContent{
			Subject: liquidLiteral(msg.Subject),
			HTML:    liquidLiteral(body),
			Text:    liquidLiteral(msg.Text),
		},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", t.base+"/v1/Emails", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	r.SetBasicAuth(t.cfg.APIKeySID, t.cfg.APIKeySecret)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	res, err := t.http.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil // 202: queued at Twilio, which delivers it on its own
	}
	why := res.Status
	var e teError
	if json.Unmarshal(out, &e) == nil {
		var parts []string
		for _, m := range []string{e.Message, e.Detail} {
			if m != "" {
				parts = append(parts, m)
			}
		}
		for _, x := range e.Errors {
			m := x.Message
			if m == "" {
				m = x.Detail
			}
			if p := x.Path + x.Field; p != "" {
				m = p + ": " + m
			}
			parts = append(parts, m)
		}
		if len(parts) > 0 {
			why += ": " + strings.Join(parts, "; ")
		}
	}
	switch res.StatusCode {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusInternalServerError:
		// 400 and 413: the message itself was refused. 500: Twilio's documentation says not
		// to retry it (the request may have been taken). 401 and 403 (wrong credentials, an
		// unverified sender), 429 and 503 may pass later, so they are retried.
		return fmt.Errorf("%w: twilio_email: %s", ErrRejected, why)
	}
	return fmt.Errorf("twilio_email: %s", why)
}
