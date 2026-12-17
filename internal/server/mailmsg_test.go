package server

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
)

func composer(tokens map[string]string) *Server {
	th := &theme{file: themeFile{Tokens: tokens}}
	cfg := &config.Config{Issuer: "https://id.example.com"}
	cfg.Passkeys.RPName = `Acme <b>"ID"</b>`
	cfg.UI.Theme = "default"
	return &Server{cfg: cfg, themes: &themeSet{themes: map[string]*theme{"default": th}}}
}

func TestLetterEscapes(t *testing.T) {
	s := composer(nil)
	m := s.compose(letter{
		Subject: "Hi <script>",
		Intro:   `Changed to "x@example.com"<img src=x onerror=alert(1)>`,
		Action:  "Go",
		Link:    `https://id.example.com/ui/reset#token=a"b<c`,
		Note:    "Note & more",
	})
	for _, bad := range []string{"<script>", "<img", "<b>", `a"b`, "Note & more"} {
		if strings.Contains(m.HTML, bad) {
			t.Fatalf("HTML carries %q unescaped:\n%s", bad, m.HTML)
		}
	}
	if !strings.Contains(m.Text, "https://id.example.com/ui/reset#token=") || !strings.Contains(m.HTML, `href="https://id.example.com/ui/reset#token=`) {
		t.Fatalf("link missing:\n%s\n%s", m.Text, m.HTML)
	}
	if !strings.HasSuffix(m.Subject, " – "+s.cfg.Passkeys.RPName) {
		t.Fatalf("subject %q", m.Subject)
	}
}

func TestLetterWithoutLink(t *testing.T) {
	m := composer(nil).compose(letter{Subject: "Your account was deleted", Intro: "Gone."})
	if strings.Contains(m.HTML, "<a ") || strings.Contains(m.HTML, "paste this link") {
		t.Fatalf("a notice without a link has a button:\n%s", m.HTML)
	}
	if m.Text != "Gone.\n\n-- \n"+`Acme <b>"ID"</b>`+" · https://id.example.com\n" {
		t.Fatalf("text %q", m.Text)
	}
}

func TestLetterStyleFromTheme(t *testing.T) {
	m := composer(map[string]string{
		"color-primary": "#0b7a5a",
		"color-bg":      "red; background:url(https://evil.example/x)",
		"color-text":    "expression(alert(1))",
		"font-family":   `"Inter", sans-serif`,
		"font-heading":  "x;}</style><script>",
	}).compose(letter{Subject: "s", Intro: "i", Action: "a", Link: "https://id.example.com/x"})
	if !strings.Contains(m.HTML, "background:#0b7a5a") {
		t.Fatal("theme colour not used")
	}
	if !strings.Contains(m.HTML, "font-family:&#34;Inter&#34;, sans-serif") {
		t.Fatalf("theme font not used:\n%s", m.HTML)
	}
	for _, bad := range []string{"evil.example", "expression(", "<script>", "</style>"} {
		if strings.Contains(m.HTML, bad) {
			t.Fatalf("unsafe theme value %q reached the HTML", bad)
		}
	}
	if !strings.Contains(m.HTML, "background:#f4f1ea") {
		t.Fatal("refused colour should fall back to the default")
	}
}

func TestLetterFontQuotesMustPair(t *testing.T) {
	for _, font := range []string{`"x`, `'x`, `"a", "b`, `x"`, `"a'`, `a,,b`, `"a"b"`} {
		m := composer(map[string]string{"font-family": font}).compose(letter{Subject: "s", Intro: "i"})
		if !strings.Contains(m.HTML, "font-family:-apple-system") {
			t.Errorf("font %q was used", font)
		}
	}
	for _, font := range []string{`"Inter", sans-serif`, `'Iowan Old Style', Georgia, serif`, `system-ui`, `Helvetica Neue, Arial`} {
		if !validFontList(font) {
			t.Errorf("font %q refused", font)
		}
	}
}

// The visible fallback link reads exactly like the href, for links built from an issuer that
// config accepts.
func TestLetterLinkTextMatchesHref(t *testing.T) {
	link := "https://id.example.com:8443/auth/v1_x~y%20z/ui/reset#token=AbC-_123"
	m := composer(nil).compose(letter{Subject: "s", Intro: "i", Action: "a", Link: link})
	if !strings.Contains(m.HTML, `href="`+link+`"`) || !strings.Contains(m.HTML, `>`+link+`</a>`) {
		t.Fatalf("href and text differ from %q:\n%s", link, m.HTML)
	}
}

type slowMailer struct {
	mu   sync.Mutex
	sent []string
}

func (m *slowMailer) Send(_ context.Context, to string, msg mail.Message) error {
	if strings.HasPrefix(msg.Subject, "first") {
		time.Sleep(50 * time.Millisecond) // the first message is slow to send
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, to+":"+strings.Fields(msg.Subject)[0])
	return nil
}

// Mail to one address arrives in the order it was made, even when an earlier message is
// slower to send; another address doesn't wait for it.
func TestMailInOrderPerRecipient(t *testing.T) {
	s := composer(nil)
	m := &slowMailer{}
	s.mailer = m
	s.log = slog.New(slog.DiscardHandler)
	s.deliverMail("a@example.com", letter{Subject: "first", Intro: "1"})
	s.deliverMail("a@example.com", letter{Subject: "second", Intro: "2"})
	s.deliverMail("b@example.com", letter{Subject: "other", Intro: "3"})
	s.deliverMail("a@example.com", letter{Subject: "third", Intro: "4"})
	s.mailOut.wait()
	got := strings.Join(m.sent, " ")
	if got != "b@example.com:other a@example.com:first a@example.com:second a@example.com:third" {
		t.Fatalf("sent %s", got)
	}
}
