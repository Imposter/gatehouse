// Package mail sends Gatehouse's account emails: over SMTP, or through the SendGrid or Twilio Email API.
package mail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
)

// Message is one email: a plain-text body, and optionally an HTML version of the same text.
type Message struct {
	Subject string
	Text    string
	HTML    string
}

// Sender sends one message.
type Sender interface {
	Send(ctx context.Context, to string, m Message) error
}

// ErrRejected marks a failure that sending again won't fix: the address is malformed, or the
// mail server refused the recipient for good (a 5xx reply to RCPT). Other failures (the
// server is down, a 4xx reply, a wrong SMTP password) may pass once things are fixed.
var ErrRejected = errors.New("mail: recipient rejected")

// Permanent reports a failure that sending again won't fix.
func Permanent(err error) bool { return errors.Is(err, ErrRejected) }

type SMTP struct {
	cfg *config.SMTP
}

func NewSMTP(cfg *config.SMTP) *SMTP { return &SMTP{cfg: cfg} }

func (m *SMTP) Send(ctx context.Context, to string, msg Message) error {
	if _, err := mail.ParseAddress(to); err != nil || strings.ContainsAny(to, "\r\n") {
		return fmt.Errorf("%w: bad address", ErrRejected)
	}
	head, body, err := encode(msg)
	if err != nil {
		return err
	}
	from, _ := mail.ParseAddress(m.cfg.From)
	addr := net.JoinHostPort(m.cfg.Host, fmt.Sprint(m.cfg.Port))
	d := net.Dialer{Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var conn net.Conn
	tlsCfg := &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}
	if m.cfg.TLS == "tls" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if m.cfg.TLS == "starttls" {
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if m.cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		var te *textproto.Error
		if errors.As(err, &te) && te.Code >= 500 {
			return fmt.Errorf("%w: %w", ErrRejected, err)
		}
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	raw := "From: " + m.cfg.From + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("utf-8", msg.Subject) + "\r\n" +
		"Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Auto-Submitted: auto-generated\r\n" +
		head + "\r\n" + body
	if _, err := w.Write([]byte(raw)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// encode returns the content headers and body of a message: plain text alone, or plain text
// and HTML as multipart/alternative. Parts are quoted-printable, so no line is too long for SMTP.
func encode(m Message) (head, body string, err error) {
	if m.HTML == "" {
		return "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n", qp(m.Text), nil
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	boundary := "gatehouse-" + hex.EncodeToString(b[:])
	var sb strings.Builder
	for _, p := range []struct{ typ, content string }{{"text/plain", m.Text}, {"text/html", m.HTML}} {
		sb.WriteString("--" + boundary + "\r\n")
		sb.WriteString("Content-Type: " + p.typ + "; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		sb.WriteString(qp(p.content) + "\r\n")
	}
	sb.WriteString("--" + boundary + "--\r\n")
	// Folded, so the header line stays under 78 characters.
	return "Content-Type: multipart/alternative;\r\n boundary=\"" + boundary + "\"\r\n", sb.String(), nil
}

func qp(s string) string {
	var b strings.Builder
	w := quotedprintable.NewWriter(&b)
	w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")))
	w.Close()
	return b.String()
}
