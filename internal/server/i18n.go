package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/language"

	"github.com/Imposter/gatehouse/internal/i18n"
	"github.com/Imposter/gatehouse/internal/store"
)

// Localization. Every UI page and account email is in one of the realm's offered languages
// (i18n.locales). A page's is, in order: the app's ui_locales (OpenID Connect Core §3.1.2.1,
// on /authorize, in a PAR or request object, or on the logout request), the signed-in user's
// saved choice, the language picker's cookie, the browser's Accept-Language, and last
// i18n.default_locale. An email's is the recipient's saved choice, else the language of the
// page that caused it, else the default.
//
// The server writes the page's language into the HTML (lang, dir, and where the UI finds the
// catalog), so the page needs no inline script and the CSP stays strict.

const (
	cookieLocale = "gh_locale"
	// localeHeader carries the UI page's language on its API calls, so an email a call sends
	// is in the language the person was reading.
	localeHeader = "X-Gatehouse-Locale"
	// maxUILocales bounds the ui_locales kept with an interaction.
	maxUILocales = 256
)

// Where a page's language came from.
const (
	localeFromUILocales = "ui_locales"
	localeFromUser      = "user"
	localeFromCookie    = "cookie"
	localeFromBrowser   = "browser"
	localeFromDefault   = "default"
)

// offeredLocales lists the realm's languages, the default first.
func (s *Server) offeredLocales() []string { return s.cfg().I18n.Offered() }

func (s *Server) localeMatcher() *i18n.Matcher {
	s.matcherOnce.Do(func() { s.matcher = i18n.NewMatcher(s.offeredLocales()) })
	return s.matcher
}

// defaultCatalog is the realm's default language.
func (s *Server) defaultCatalog() *i18n.Catalog {
	if c := i18n.Get(s.offeredLocales()[0]); c != nil {
		return c
	}
	return i18n.Get(i18n.Source)
}

// offeredLocale returns the offered locale a single tag names (after matching: "de-AT" is
// "de"), or "".
func (s *Server) offeredLocale(tag string) string {
	if tag == "" || len(tag) > 64 {
		return ""
	}
	t, err := language.Parse(tag)
	if err != nil {
		return ""
	}
	l, _ := s.localeMatcher().Match(t)
	return l
}

// negotiateLocale picks a page's language: ui_locales, the user's choice, the picker's
// cookie, Accept-Language, the default. It returns the locale and where it came from.
func (s *Server) negotiateLocale(r *http.Request, uiLocales string, u *store.User) (string, string) {
	m := s.localeMatcher()
	if l, ok := m.Match(i18n.ParseList(uiLocales)...); ok {
		return l, localeFromUILocales
	}
	if u != nil {
		if l := s.offeredLocale(u.Locale); l != "" {
			return l, localeFromUser
		}
	}
	if l := s.offeredLocale(s.cookieValue(r, cookieLocale)); l != "" {
		return l, localeFromCookie
	}
	if l, ok := m.Match(i18n.ParseAcceptLanguage(r.Header.Get("Accept-Language"))...); ok {
		return l, localeFromBrowser
	}
	return s.offeredLocales()[0], localeFromDefault
}

// mailCatalog is the language of an email to u (nil when the recipient has no account, or
// it isn't at hand): their saved choice, else the page that asked (r, nil for none), else
// the default.
func (s *Server) mailCatalog(r *http.Request, u *store.User) *i18n.Catalog {
	if u != nil {
		if l := s.offeredLocale(u.Locale); l != "" {
			return i18n.Get(l)
		}
	}
	if r != nil {
		l := s.offeredLocale(r.Header.Get(localeHeader))
		if l == "" {
			l, _ = s.negotiateLocale(r, "", nil)
		}
		if c := i18n.Get(l); c != nil {
			return c
		}
	}
	return s.defaultCatalog()
}

// cleanUILocales keeps the well-formed tags of a ui_locales parameter, in order.
func cleanUILocales(v string) string {
	var out []string
	n := 0
	for _, t := range i18n.ParseList(v) {
		tag := t.String()
		if n+len(tag)+1 > maxUILocales {
			break
		}
		n += len(tag) + 1
		out = append(out, tag)
	}
	return strings.Join(out, " ")
}

// ---- the page --------------------------------------------------------------------------

// localizePage writes the page's language into the UI's index.html: <html lang dir> and
// the catalog's address as data attributes, and the noscript text.
func (s *Server) localizePage(w http.ResponseWriter, r *http.Request, page []byte) []byte {
	uiLocales := r.URL.Query().Get("ui_locales")
	if id := r.URL.Query().Get("i"); id != "" {
		if ix, err := s.store.PendingInteraction(r.Context(), id); err == nil && ix.BrowserHash == store.Hash(s.cookieValue(r, cookieBrowser)) {
			uiLocales = ix.Params.UILocales
		}
	}
	_, u := s.currentSession(r)
	tag, source := s.negotiateLocale(r, uiLocales, u)
	cat := i18n.Get(tag)
	if cat == nil {
		return page
	}
	w.Header().Set("Content-Language", tag)
	attrs := `<html lang="` + html.EscapeString(tag) + `" dir="` + cat.Dir + `"` +
		` data-gh-locales="` + html.EscapeString(strings.Join(s.offeredLocales(), " ")) + `"` +
		` data-gh-locale-source="` + source + `"` +
		` data-gh-catalog="` + html.EscapeString(s.catalogURL(cat)) + `"`
	// The picker is no use where ui_locales or the user's own choice decides.
	if s.cfg().I18n.ShowPicker() && source != localeFromUILocales && source != localeFromUser {
		attrs += ` data-gh-picker=""`
	}
	page = bytes.Replace(page, []byte(`<html lang="en">`), []byte(attrs+">"), 1)
	noscript := html.EscapeString(cat.T("page.noscript", nil))
	return bytes.Replace(page, []byte("<noscript>This page needs JavaScript.</noscript>"), []byte("<noscript>"+noscript+"</noscript>"), 1)
}

// ---- the catalog the UI loads ----------------------------------------------------------

// uiCatalog is a catalog as the UI loads it: the UI's messages (not the emails').
type uiCatalog struct {
	Locale   string            `json:"locale"`
	Dir      string            `json:"dir"`
	Messages map[string]string `json:"messages"` // open-ended: message id -> text
}

type builtCatalog struct {
	body    []byte
	version string
}

var uiCatalogs sync.Map // tag -> *builtCatalog

func uiCatalogOf(c *i18n.Catalog) *builtCatalog {
	if b, ok := uiCatalogs.Load(c.Tag); ok {
		return b.(*builtCatalog)
	}
	msgs := c.Messages()
	maps.DeleteFunc(msgs, func(k, _ string) bool { return strings.HasPrefix(k, "mail.") })
	body, _ := json.Marshal(uiCatalog{Locale: c.Tag, Dir: c.Dir, Messages: msgs})
	sum := sha256.Sum256(body)
	b := &builtCatalog{body: body, version: hex.EncodeToString(sum[:6])}
	uiCatalogs.Store(c.Tag, b)
	return b
}

// catalogURL is where the UI loads a catalog. The version changes with its content, so the
// browser may keep it as long as it likes.
func (s *Server) catalogURL(c *i18n.Catalog) string {
	return s.cfg().URL("/ui/locales/"+c.Tag+".json") + "?v=" + uiCatalogOf(c).version
}

func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	tag, ok := strings.CutSuffix(r.PathValue("file"), ".json")
	c := i18n.Get(tag)
	if !ok || c == nil || !slices.Contains(s.offeredLocales(), tag) {
		http.NotFound(w, r)
		return
	}
	b := uiCatalogOf(c)
	if r.URL.Query().Get("v") == b.version {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b.body)
}

// apiSetLocale is the language picker: it remembers the choice in a cookie ("" forgets it).
func (s *Server) apiSetLocale(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		Locale string `json:"locale"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.Locale == "" {
		s.clearCookie(w, cookieLocale)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !slices.Contains(s.offeredLocales(), body.Locale) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_request"})
		return
	}
	s.setCookie(w, cookieLocale, body.Locale, 365*24*time.Hour)
	w.WriteHeader(http.StatusNoContent)
}

// ---- email -----------------------------------------------------------------------------

// mailText formats an email's messages in one language, with the mail theme's overrides.
type mailText struct {
	cat *i18n.Catalog
	o   i18n.Overrides
}

func (s *Server) mailText(r *http.Request, u *store.User) mailText {
	cat := s.mailCatalog(r, u)
	return mailText{cat: cat, o: s.themeOverrides(s.themeByName(s.cfg().UI.Theme), cat.Tag)}
}

func (m mailText) T(id string, vars ...string) string { return m.cat.T(id, m.o, vars...) }

// duration says how long d is, in words: "3 days", "an hour", "15 minutes".
func (m mailText) duration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return m.cat.N("mail.duration.days", int(d.Hours()/24), m.o)
	case d >= time.Hour:
		return m.cat.N("mail.duration.hours", int(d.Hours()), m.o)
	case d >= time.Minute && d%time.Minute == 0:
		return m.cat.N("mail.duration.minutes", int(d.Minutes()), m.o)
	}
	return m.cat.N("mail.duration.seconds", int(d.Round(time.Second).Seconds()), m.o)
}
