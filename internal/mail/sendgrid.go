package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
)

// SendGrid sends mail through Twilio SendGrid's v3 Mail Send API.
type SendGrid struct {
	cfg  *config.SendGrid
	base string
	http *http.Client
}

// sendGridBase is the API's address for each region.
var sendGridBase = map[string]string{
	"global": "https://api.sendgrid.com",
	"eu":     "https://api.eu.sendgrid.com",
}

// NewSendGrid sends through the API at the region's address, or at base when it is set
// (tests). client should time out (sendgrid.timeout) and not follow redirects.
func NewSendGrid(cfg *config.SendGrid, base string, client *http.Client) *SendGrid {
	if base == "" {
		base = sendGridBase[cfg.Region]
	}
	return &SendGrid{cfg: cfg, base: strings.TrimSuffix(base, "/"), http: client}
}

type sgAddress struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

type sgPersonalization struct {
	To []sgAddress `json:"to"`
}

type sgContent struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type sgToggle struct {
	Enable bool `json:"enable"`
}

// sgTracking turns SendGrid's tracking off. Click tracking would send every link (reset
// links, sign-in links) through SendGrid's redirector, so a one-time token would pass
// through another party and could be opened by it; open tracking adds a pixel.
type sgTracking struct {
	ClickTracking        sgClickTracking `json:"click_tracking"`
	OpenTracking         sgToggle        `json:"open_tracking"`
	SubscriptionTracking sgToggle        `json:"subscription_tracking"`
	GoogleAnalytics      sgToggle        `json:"ganalytics"`
}

type sgClickTracking struct {
	Enable     bool `json:"enable"`
	EnableText bool `json:"enable_text"`
}

type sgMessage struct {
	Personalizations []sgPersonalization `json:"personalizations"`
	From             sgAddress           `json:"from"`
	Subject          string              `json:"subject"`
	Content          []sgContent         `json:"content"`
	TrackingSettings sgTracking          `json:"tracking_settings"`
}

type sgErrors struct {
	Errors []struct {
		Message string `json:"message"`
		Field   string `json:"field"`
	} `json:"errors"`
}

func (s *SendGrid) Send(ctx context.Context, to string, msg Message) error {
	if _, err := mail.ParseAddress(to); err != nil || strings.ContainsAny(to, "\r\n") {
		return fmt.Errorf("%w: bad address", ErrRejected)
	}
	from, err := mail.ParseAddress(s.cfg.From)
	if err != nil {
		return fmt.Errorf("sendgrid.from: %w", err)
	}
	m := sgMessage{
		Personalizations: []sgPersonalization{{To: []sgAddress{{Email: to}}}},
		From:             sgAddress{Email: from.Address, Name: from.Name},
		Subject:          msg.Subject,
		Content:          []sgContent{{Type: "text/plain", Value: msg.Text}},
	}
	if msg.HTML != "" {
		m.Content = append(m.Content, sgContent{Type: "text/html", Value: msg.HTML})
	}
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", s.base+"/v3/mail/send", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return nil
	}
	why := res.Status
	var e sgErrors
	if json.Unmarshal(raw, &e) == nil && len(e.Errors) > 0 {
		parts := make([]string, 0, len(e.Errors))
		for _, x := range e.Errors {
			if x.Field != "" {
				parts = append(parts, x.Field+": "+x.Message)
			} else {
				parts = append(parts, x.Message)
			}
		}
		why += ": " + strings.Join(parts, "; ")
	}
	switch res.StatusCode {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		// The message itself was refused (a malformed or refused address, too large):
		// sending it again won't help. 401 and 403 (a wrong key, an unverified sender) and
		// 429 or 5xx may pass once fixed, so they are retried.
		return fmt.Errorf("%w: sendgrid: %s", ErrRejected, why)
	}
	return fmt.Errorf("sendgrid: %s", why)
}
