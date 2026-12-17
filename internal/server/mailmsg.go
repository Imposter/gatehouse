package server

import (
	"bytes"
	"html/template"
	"regexp"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/mail"
)

// letter is the content of an account email: a line saying why it was sent, then optionally a
// button with its link and a note (when the link expires, what to do if it wasn't you).
type letter struct {
	// text is the language the letter is written in (its messages come from it); unset, the
	// realm's default.
	text    mailText
	Subject string
	Intro   string
	Action  string // the button's label
	Link    string
	Note    string
	// ValidFor is how long the message is worth sending: its one-time link's lifetime. A
	// message the mail server hasn't taken by then is given up. 0: a day.
	ValidFor time.Duration
}

// compose renders a letter as plain text and as HTML in the default theme's colours.
func (s *Server) compose(l letter) mail.Message {
	if l.text.cat == nil {
		l.text = s.mailText(nil, nil)
	}
	name := s.cfg().Passkeys.RPName
	text := l.Intro + "\n\n"
	if l.Link != "" {
		text += l.Link + "\n\n"
	}
	if l.Note != "" {
		text += l.Note + "\n\n"
	}
	text += "-- \n" + name + " · " + s.cfg().Issuer + "\n"
	var b bytes.Buffer
	err := letterHTML.Execute(&b, struct {
		letter
		Name, Issuer        string
		Lang, Dir, LinkHelp string
		Style               mailStyle
	}{l, name, s.cfg().Issuer, l.text.cat.Tag, l.text.cat.Dir, l.text.T("mail.footer_link"), s.mailStyle()})
	html := b.String()
	if err != nil {
		html = "" // plain text still goes out
	}
	return mail.Message{Subject: l.Subject + " – " + name, Text: text, HTML: html}
}

// The fields are template.CSS so the quoted font names survive; mailStyle lets in only values
// that can't leave the CSS property they are written into.
type mailStyle struct{ Bg, Surface, Text, Muted, Border, Primary, PrimaryText, Font, Heading template.CSS }

var (
	hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$`)
	// One family in a font list: a quoted name, or bare words. Quotes must pair, or the CSS
	// string would run on and swallow the properties after it.
	fontFamily = regexp.MustCompile(`^("[A-Za-z0-9 -]{1,60}"|'[A-Za-z0-9 -]{1,60}'|[A-Za-z0-9-]{1,60}( [A-Za-z0-9-]{1,60})*)$`)
)

// mailStyle takes the default theme's colours and fonts. Mail clients ignore stylesheets and
// CSS variables, so the values are written into the HTML; only plain hex colours and font
// lists are used, and anything else keeps Gatehouse's own.
func (s *Server) mailStyle() mailStyle {
	st := mailStyle{
		Bg: "#f6f7f9", Surface: "#ffffff", Text: "#16181d", Muted: "#5b6270", Border: "#e3e6eb",
		Primary: "#4f46e5", PrimaryText: "#ffffff",
		Font:    `-apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`,
		Heading: `-apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`,
	}
	t := s.themeByName(s.cfg().UI.Theme)
	if t == nil {
		return st
	}
	tok := t.file.Tokens
	for key, dst := range map[string]*template.CSS{
		"color-bg": &st.Bg, "color-surface": &st.Surface, "color-text": &st.Text, "color-muted": &st.Muted,
		"color-border": &st.Border, "color-primary": &st.Primary, "color-primary-text": &st.PrimaryText,
	} {
		if v := tok[key]; hexColor.MatchString(v) {
			*dst = template.CSS(v)
		}
	}
	for key, dst := range map[string]*template.CSS{"font-family": &st.Font, "font-heading": &st.Heading} {
		if v := tok[key]; validFontList(v) {
			*dst = template.CSS(v)
		}
	}
	return st
}

func validFontList(v string) bool {
	families := strings.Split(v, ",")
	if len(v) > 200 || len(families) > 10 {
		return false
	}
	for _, f := range families {
		if !fontFamily.MatchString(strings.TrimSpace(f)) {
			return false
		}
	}
	return true
}

// Tables and inline styles, because that is what mail clients render. The template escapes
// every value for where it lands (text, attribute, URL or CSS).
var letterHTML = template.Must(template.New("letter").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light"><title>{{.Subject}}</title></head>
<body dir="{{.Dir}}" style="margin:0;padding:0;background:{{.Style.Bg}};">
<table role="presentation" dir="{{.Dir}}" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:{{.Style.Bg}};"><tr><td align="center" style="padding:40px 16px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:480px;background:{{.Style.Surface}};border:1px solid {{.Style.Border}};border-radius:16px;">
<tr><td style="padding:36px 36px 8px;font-family:{{.Style.Heading}};font-size:18px;color:{{.Style.Text}};">{{.Name}}</td></tr>
<tr><td style="padding:16px 36px 0;font-family:{{.Style.Heading}};font-size:26px;line-height:1.25;color:{{.Style.Text}};">{{.Subject}}</td></tr>
<tr><td style="padding:16px 36px 0;font-family:{{.Style.Font}};font-size:16px;line-height:1.55;color:{{.Style.Text}};">{{.Intro}}</td></tr>
{{if .Link}}<tr><td style="padding:28px 36px 0;"><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td style="border-radius:10px;background:{{.Style.Primary}};">
<a href="{{.Link}}" style="display:inline-block;padding:13px 22px;font-family:{{.Style.Font}};font-size:16px;font-weight:600;color:{{.Style.PrimaryText}};text-decoration:none;border-radius:10px;">{{.Action}}</a>
</td></tr></table></td></tr>{{end}}
{{if .Note}}<tr><td style="padding:28px 36px 0;font-family:{{.Style.Font}};font-size:14px;line-height:1.55;color:{{.Style.Muted}};">{{.Note}}</td></tr>{{end}}
{{if .Link}}<tr><td style="padding:20px 36px 0;font-family:{{.Style.Font}};font-size:13px;line-height:1.5;color:{{.Style.Muted}};">{{.LinkHelp}}<br><a href="{{.Link}}" style="color:{{.Style.Primary}};word-break:break-all;">{{.Link}}</a></td></tr>{{end}}
<tr><td style="padding:0 0 36px;"></td></tr>
</table>
<p style="margin:20px 0 0;font-family:{{.Style.Font}};font-size:12px;color:{{.Style.Muted}};">{{.Name}} · {{.Issuer}}</p>
</td></tr></table>
</body></html>
`))
