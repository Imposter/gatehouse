package mail

import (
	"bufio"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
	"testing"
)

func bufioReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

func headers(t *testing.T, head string) textproto.MIMEHeader {
	t.Helper()
	h, err := textproto.NewReader(bufioReader(head + "\r\n")).ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestPlainOnly(t *testing.T) {
	text := "Héllo\nhttps://example.com/ui/verify#token=" + strings.Repeat("x", 120) + "\n"
	head, body, err := encode(Message{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	if ct := headers(t, head).Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("content type %q", ct)
	}
	for _, line := range strings.Split(body, "\r\n") {
		if len(line) > 76 {
			t.Fatalf("line too long for SMTP: %q", line)
		}
	}
	got, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if strings.ReplaceAll(string(got), "\r\n", "\n") != text {
		t.Fatalf("round trip: %q", got)
	}
}

func TestAlternative(t *testing.T) {
	m := Message{Text: "plain text\n", HTML: "<p>html</p>"}
	head, body, err := encode(m)
	if err != nil {
		t.Fatal(err)
	}
	typ, params, err := mime.ParseMediaType(headers(t, head).Get("Content-Type"))
	if err != nil || typ != "multipart/alternative" {
		t.Fatalf("content type %q %v", typ, err)
	}
	r := multipart.NewReader(strings.NewReader(body), params["boundary"])
	var parts []string
	for {
		p, err := r.NextPart() // decodes quoted-printable
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		parts = append(parts, p.Header.Get("Content-Type")+"|"+strings.ReplaceAll(string(b), "\r\n", "\n"))
	}
	want := []string{"text/plain; charset=utf-8|plain text\n", "text/html; charset=utf-8|<p>html</p>"}
	if strings.Join(parts, "\n--\n") != strings.Join(want, "\n--\n") {
		t.Fatalf("parts %q", parts)
	}
	// Plain text first: clients show the last part they can render.
	for _, line := range strings.Split(head, "\r\n") {
		if len(line) > 78 {
			t.Fatalf("header line over 78 characters: %q", line)
		}
	}
}
