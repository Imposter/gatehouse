package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/secretbox"
	"github.com/Imposter/gatehouse/internal/store/storetest"
	"github.com/Imposter/gatehouse/internal/theme"
)

func composer(tokens map[string]string) *Server {
	th := &theme.Theme{ID: theme.DefaultName, File: theme.File{Tokens: tokens}}
	cfg := &config.Config{Issuer: "https://id.example.com"}
	cfg.Passkeys.RPName = `Acme <b>"ID"</b>`
	cfg.UI.Theme = "default"
	return withConfig(&Server{themes: theme.NewSet(th)}, cfg)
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
	if !strings.HasSuffix(m.Subject, " – "+s.cfg().Passkeys.RPName) {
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
	if !strings.Contains(m.HTML, "background:#f5f6f4") {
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
	s := mailTestServer(t, &slowMailer{})
	m := s.mailer.(*slowMailer)
	s.deliverMail("a@example.com", letter{Subject: "first", Intro: "1"})
	s.deliverMail("a@example.com", letter{Subject: "second", Intro: "2"})
	s.deliverMail("b@example.com", letter{Subject: "other", Intro: "3"})
	s.deliverMail("A@example.com", letter{Subject: "third", Intro: "4"})
	runMail(t, s)
	s.waitMail(5 * time.Second)
	got := strings.Join(m.sent, " ")
	if got != "b@example.com:other a@example.com:first a@example.com:second A@example.com:third" {
		t.Fatalf("sent %s", got)
	}
}

// mailTestServer is a composer with a store, a secret box and mailer, for the outbox.
func mailTestServer(t *testing.T, mailer mail.Sender) *Server {
	t.Helper()
	s := composer(nil)
	s.store = storetest.Open(t)
	s.mailer = mailer
	s.log = slog.New(slog.DiscardHandler)
	box, err := secretbox.Load(filepath.Join(t.TempDir(), "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	s.box = box
	return s
}

// runMail runs the server's mail worker until the test ends.
func runMail(t *testing.T, s *Server) {
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.RunMail(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
}

// flakyMailer fails until told to work, or rejects every message.
type flakyMailer struct {
	mu     sync.Mutex
	fails  int
	reject bool
	sent   []string
}

func (m *flakyMailer) Send(_ context.Context, to string, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reject {
		return fmt.Errorf("%w: 550 no such user", mail.ErrRejected)
	}
	if m.fails > 0 {
		m.fails--
		return errors.New("421 try again later")
	}
	m.sent = append(m.sent, to+":"+strings.Fields(msg.Subject)[0])
	return nil
}

// A message the mail server didn't take stays queued and is retried after a pause, and the
// recipient's later mail waits for it.
func TestMailRetried(t *testing.T) {
	m := &flakyMailer{fails: 1}
	s := mailTestServer(t, m)
	ctx := context.Background()
	s.deliverMail("a@example.com", letter{Subject: "first"})
	s.deliverMail("a@example.com", letter{Subject: "second"})
	if n, err := s.sendMailRound(ctx); n != 1 || err != nil {
		t.Fatalf("round: %d %v", n, err)
	}
	if n, _ := s.store.PendingMail(ctx); n != 2 || len(m.sent) != 0 {
		t.Fatalf("after a failure: %d queued, sent %v", n, m.sent)
	}
	if n, _ := s.sendMailRound(ctx); n != 0 {
		t.Fatal("retried before the pause")
	}
	s.store.DB().Exec(`UPDATE mail_outbox SET next_at = 0`)
	for range 2 {
		s.sendMailRound(ctx)
	}
	if strings.Join(m.sent, " ") != "a@example.com:first a@example.com:second" {
		t.Fatalf("sent %v", m.sent)
	}
}

// A refused address and a message past its link's lifetime are given up.
func TestMailGivenUp(t *testing.T) {
	m := &flakyMailer{reject: true}
	s := mailTestServer(t, m)
	ctx := context.Background()
	s.deliverMail("a@example.com", letter{Subject: "rejected"})
	s.sendMailRound(ctx)
	m.reject = false
	s.deliverMail("b@example.com", letter{Subject: "late", ValidFor: time.Second})
	s.store.DB().Exec(`UPDATE mail_outbox SET expires_at = 0`)
	s.sendMailRound(ctx)
	if n, _ := s.store.PendingMail(ctx); n != 0 || len(m.sent) != 0 {
		t.Fatalf("%d queued, sent %v", n, m.sent)
	}
	events, _ := s.store.AuditEvents(ctx, "mail_failed", 10)
	if len(events) != 2 {
		t.Fatalf("audited %d", len(events))
	}
}

// Queued mail holds its links sealed, and an instance with another secret key can't send it.
func TestMailSealed(t *testing.T) {
	m := &flakyMailer{}
	s := mailTestServer(t, m)
	ctx := context.Background()
	s.deliverMail("a@example.com", letter{Subject: "s", Link: "https://id.example.com/ui/reset#token=SECRET-TOKEN"})
	var body []byte
	s.store.DB().Raw(`SELECT body FROM mail_outbox`).Scan(&body)
	if len(body) == 0 || strings.Contains(string(body), "SECRET-TOKEN") || strings.Contains(string(body), "a@example.com") {
		t.Fatalf("queued in the clear: %q", body)
	}
	other, _ := secretbox.Load(filepath.Join(t.TempDir(), "other.key"))
	s.box = other
	s.sendMailRound(ctx)
	if n, _ := s.store.PendingMail(ctx); n != 0 || len(m.sent) != 0 {
		t.Fatalf("%d queued, sent %v", n, m.sent)
	}
}

func TestMailRetryDelay(t *testing.T) {
	for _, c := range []struct {
		attempts int
		want     time.Duration
	}{{1, 30 * time.Second}, {2, time.Minute}, {3, 2 * time.Minute}, {6, 15 * time.Minute}, {50, 15 * time.Minute}} {
		if got := mailRetryDelay(c.attempts); got != c.want {
			t.Errorf("attempt %d: %v, want %v", c.attempts, got, c.want)
		}
	}
}
