package server

import (
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/theme"
	"github.com/Imposter/gatehouse/ui"
)

// pageLang is the language Gatehouse wrote into a UI page.
type pageLang struct {
	Lang, Dir, Locales, Source, Catalog, Noscript string
	Picker                                        bool
	ContentLanguage                               string
}

var (
	htmlTag    = regexp.MustCompile(`<html[^>]*>`)
	htmlAttr   = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)
	noscriptRe = regexp.MustCompile(`<noscript>(.*)</noscript>`)
)

// uiPage GETs a UI page in the browser, with extra request headers.
func (b *browser) uiPage(path string, hdr map[string]string) pageLang {
	b.e.t.Helper()
	req, _ := http.NewRequest("GET", b.e.issuer+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		b.e.t.Fatalf("GET %s: %d", path, res.StatusCode)
	}
	tag := htmlTag.FindString(string(body))
	p := pageLang{ContentLanguage: res.Header.Get("Content-Language")}
	for _, m := range htmlAttr.FindAllStringSubmatch(tag, -1) {
		switch m[1] {
		case "lang":
			p.Lang = m[2]
		case "dir":
			p.Dir = m[2]
		case "data-gh-locales":
			p.Locales = m[2]
		case "data-gh-locale-source":
			p.Source = m[2]
		case "data-gh-catalog":
			p.Catalog = strings.ReplaceAll(m[2], "&amp;", "&")
		}
	}
	p.Picker = strings.Contains(tag, "data-gh-picker")
	if m := noscriptRe.FindStringSubmatch(string(body)); m != nil {
		p.Noscript = m[1]
	}
	return p
}

// sendWith posts to an unauthenticated endpoint like send, with extra headers.
func (b *browser) sendWith(path, body string, hdr map[string]string) int {
	b.e.t.Helper()
	req, _ := http.NewRequest("POST", b.e.issuer+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gatehouse", "1")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// A page's language: ui_locales, then the user's saved choice, then the picker's cookie,
// then Accept-Language, then the default.
func TestLocaleNegotiation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()

	p := b.uiPage("/ui/forgot", nil)
	if p.Lang != "en" || p.Dir != "ltr" || p.Source != "default" || !p.Picker || p.ContentLanguage != "en" {
		t.Errorf("default: %+v", p)
	}
	if got := strings.Fields(p.Locales); len(got) != 8 || got[0] != "en" || !slices.Contains(got, "zh-Hans") {
		t.Errorf("offered: %q", p.Locales)
	}
	fr := map[string]string{"Accept-Language": "fr-CA, fr;q=0.9, en;q=0.5"}
	if p := b.uiPage("/ui/forgot", fr); p.Lang != "fr" || p.Source != "browser" || p.Noscript != "Cette page a besoin de JavaScript." {
		t.Errorf("Accept-Language: %+v", p)
	}
	if p := b.uiPage("/ui/forgot", map[string]string{"Accept-Language": "ko, *;q=0.1"}); p.Lang != "en" || p.Source != "default" {
		t.Errorf("unmatched Accept-Language: %+v", p)
	}

	// The picker's cookie beats Accept-Language.
	if st := b.sendWith("/api/v1/locale", `{"locale":"de"}`, nil); st != 204 {
		t.Fatalf("picker: %d", st)
	}
	if p := b.uiPage("/ui/forgot", fr); p.Lang != "de" || p.Source != "cookie" || !p.Picker {
		t.Errorf("cookie: %+v", p)
	}
	for _, bad := range []string{`{"locale":"ko"}`, `{"locale":"de-AT"}`, `{"locale":"<x>"}`} {
		if st := b.sendWith("/api/v1/locale", bad, nil); st != 400 {
			t.Errorf("picker %s: %d", bad, st)
		}
	}
	// Same-origin only, like every unauthenticated call.
	req, _ := http.NewRequest("POST", e.issuer+"/api/v1/locale", strings.NewReader(`{"locale":"fr"}`))
	req.Header.Set("Content-Type", "application/json")
	if res, err := b.c.Do(req); err != nil || res.StatusCode != 403 {
		t.Errorf("picker without X-Gatehouse: %v %v", res.StatusCode, err)
	}

	// ui_locales on the authorization request beats the cookie, and hides the picker.
	a := webReq()
	a.extra = url.Values{"ui_locales": {"xx-!! ar ja"}}
	u := b.follow(e.authorizeURL(a))
	if u.Path != "/ui/login" {
		t.Fatalf("login page: %s", u)
	}
	p = b.uiPage(u.RequestURI(), fr)
	if p.Lang != "ar" || p.Dir != "rtl" || p.Source != "ui_locales" || p.Picker || p.Noscript != "تحتاج هذه الصفحة إلى JavaScript." {
		t.Errorf("ui_locales: %+v", p)
	}
	// Only the browser the interaction belongs to gets its ui_locales.
	if p := e.browser().uiPage(u.RequestURI(), nil); p.Lang != "en" {
		t.Errorf("another browser: %+v", p)
	}
	// An error page about the request keeps its ui_locales.
	bad := e.issuer + "/authorize?" + url.Values{"client_id": {"web"}, "redirect_uri": {"https://evil.example/cb"}, "ui_locales": {"ja"}}.Encode()
	eu := b.follow(bad)
	if eu.Path != "/ui/error" || eu.Query().Get("ui_locales") != "ja" {
		t.Fatalf("error page: %s", eu)
	}
	if p := b.uiPage(eu.RequestURI(), nil); p.Lang != "ja" || p.Source != "ui_locales" {
		t.Errorf("error page: %+v", p)
	}

	// The user's saved choice beats the cookie, but not ui_locales.
	// (Signing up with the cookie set would send the confirmation in German.)
	b.sendWith("/api/v1/locale", `{"locale":""}`, nil)
	b.signup("pat@example.com")
	b.sendWith("/api/v1/locale", `{"locale":"de"}`, nil)
	st, acct := b.account()
	if st != 200 || acct.Profile.Locale != "" || len(acct.Profile.Locales) != 8 {
		t.Fatalf("account: %d %+v", st, acct.Profile)
	}
	if st, out := b.call("PATCH", "/api/v1/account/profile", acct.CSRF, map[string]any{"locale": "ko"}); st != 400 {
		t.Errorf("unoffered locale saved: %d %v", st, out)
	}
	if st, out := b.call("PATCH", "/api/v1/account/profile", acct.CSRF, map[string]any{"locale": "pt-BR"}); st != 204 {
		t.Fatalf("save locale: %d %v", st, out)
	}
	_, acct = b.account()
	if acct.Profile.Locale != "pt-BR" || acct.Profile.Name != "Pat" {
		t.Errorf("saving the locale changed the profile: %+v", acct.Profile)
	}
	if p := b.uiPage("/ui/account", fr); p.Lang != "pt-BR" || p.Source != "user" || p.Picker {
		t.Errorf("user's choice: %+v", p)
	}
	a = webReq()
	a.prompt = "login" // a page, though the browser is signed in
	a.extra = url.Values{"ui_locales": {"es"}}
	u = b.follow(e.authorizeURL(a))
	if p := b.uiPage(u.RequestURI(), nil); p.Lang != "es" {
		t.Errorf("ui_locales over the user's choice (%s): %+v", u, p)
	}
	// "" goes back to the browser's language.
	b.call("PATCH", "/api/v1/account/profile", acct.CSRF, map[string]any{"locale": ""})
	if p := b.uiPage("/ui/account", fr); p.Lang != "de" || p.Source != "cookie" {
		t.Errorf("choice cleared: %+v", p)
	}
}

// The UI's catalogs: only offered languages, cacheable by version, no email messages.
func TestCatalogEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "i18n: {default_locale: de, locales: [en, de, ar]}\n")
	b := e.browser()
	p := b.uiPage("/ui/logged-out", nil)
	if p.Lang != "de" || p.Locales != "de en ar" || p.Source != "default" {
		t.Fatalf("page: %+v", p)
	}
	if !strings.HasPrefix(p.Catalog, e.issuer+"/ui/locales/de.json?v=") {
		t.Fatalf("catalog URL %q", p.Catalog)
	}
	res, err := http.Get(p.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	cat := as[uiCatalog](readReply(t, res))
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("catalog: %d %s", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	if cat.Locale != "de" || cat.Dir != "ltr" || cat.Messages["login.title"] != "Anmelden" || cat.Messages["password.hint#other"] == "" {
		t.Errorf("catalog %s %s %q", cat.Locale, cat.Dir, cat.Messages["login.title"])
	}
	for k := range cat.Messages {
		if strings.HasPrefix(k, "mail.") {
			t.Errorf("email message %s served to the UI", k)
		}
	}
	if res, _ := http.Get(e.issuer + "/ui/locales/de.json"); !strings.Contains(res.Header.Get("Cache-Control"), "max-age=300") {
		t.Errorf("unversioned: %s", res.Header.Get("Cache-Control"))
	}
	if res, _ := http.Get(e.issuer + "/ui/locales/ar.json"); res.StatusCode != 200 || as[uiCatalog](readReply(t, res)).Dir != "rtl" {
		t.Error("ar catalog")
	}
	for _, path := range []string{"/ui/locales/fr.json", "/ui/locales/xx.json", "/ui/locales/de", "/ui/locales/..%2Fen.json"} {
		if res, _ := http.Get(e.issuer + path); res.StatusCode != 404 {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
	// Only offered languages: an Accept-Language for one that isn't falls back.
	if p := b.uiPage("/ui/logged-out", map[string]string{"Accept-Language": "fr"}); p.Lang != "de" {
		t.Errorf("unoffered language: %+v", p)
	}
	if st := b.sendWith("/api/v1/locale", `{"locale":"fr"}`, nil); st != 400 {
		t.Errorf("unoffered picker choice: %d", st)
	}
}

func TestLocaleDiscoveryAndClaims(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "i18n: {locales: [en, ja]}\n")
	var disc providerMetadata
	_, out := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	out.into(&disc)
	if !slices.Equal(disc.UILocalesSupported, []string{"en", "ja"}) || !slices.Contains(disc.ClaimsSupported, "locale") {
		t.Errorf("discovery: %v %v", disc.UILocalesSupported, disc.ClaimsSupported)
	}

	b := e.browser()
	tok := b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid profile"})
	if c := idtClaims(t, tok.IDToken); c.Locale != "" {
		t.Errorf("locale claim before one is chosen: %q", c.Locale)
	}
	_, acct := b.account()
	if st, out := b.call("PATCH", "/api/v1/account/profile", acct.CSRF, map[string]any{"locale": "ja"}); st != 204 {
		t.Fatalf("save: %d %v", st, out)
	}
	tok = b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid profile"})
	if c := idtClaims(t, tok.IDToken); c.Locale != "ja" {
		t.Errorf("ID token locale %q", c.Locale)
	}
	req, _ := http.NewRequest("GET", e.issuer+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if ui := as[userinfo](readReply(t, res)); ui.Locale != "ja" {
		t.Errorf("userinfo locale %q", ui.Locale)
	}
	// Without the profile scope, no locale.
	tok = b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	if c := idtClaims(t, tok.IDToken); c.Locale != "" {
		t.Errorf("locale without profile: %q", c.Locale)
	}
}

// ui_locales in a pushed authorization request reaches the page too.
func TestUILocalesThroughPAR(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	a := webReq()
	a.extra = url.Values{"ui_locales": {"fr"}}
	full, _ := url.Parse(e.authorizeURL(a))
	st, out := e.postForm("/par", full.Query(), "web", e.webCSec, nil)
	if st != 201 {
		t.Fatalf("par: %d %v", st, out)
	}
	var par struct {
		RequestURI string `json:"request_uri"`
	}
	out.into(&par)
	b := e.browser()
	u := b.follow(e.issuer + "/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {par.RequestURI}}.Encode())
	if p := b.uiPage(u.RequestURI(), nil); p.Lang != "fr" || p.Source != "ui_locales" {
		t.Errorf("PAR ui_locales: %s %+v", u, p)
	}
}

// Email goes out in the recipient's saved language, else the page's, with the language in
// the HTML.
func TestEmailInRecipientsLocale(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML)
	b := e.browser()
	// Sign-up from a page in French: the confirmation is in French.
	a := webReq()
	id, csrf := b.loginPage(a)
	req, _ := http.NewRequest("POST", e.issuer+"/api/v1/interactions/"+id+"/signup", strings.NewReader(`{"email":"ana@example.com","name":"Ana","password":"`+strongPW+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set(localeHeader, "fr")
	res, err := b.c.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("signup: %v %v", res.StatusCode, err)
	}
	res.Body.Close()
	m := e.mail.waitFor(t, "ana@example.com", "Confirmez votre adresse e-mail")
	if !strings.Contains(m.HTML, `<html lang="fr" dir="ltr">`) || !strings.Contains(m.HTML, "Si le bouton ne fonctionne pas") || !strings.Contains(m.Body, "expire dans") {
		t.Errorf("French email:\n%s\n%s", m.Body, m.HTML)
	}
	tok := linkToken(t, m.Body)
	if st, _ := b.send("/api/v1/email/verify", map[string]any{"token": tok, "password": strongPW}); st != 200 {
		t.Fatal("verify")
	}
	// The account's saved language wins over the page's.
	u, _ := e.store.PasswordLogin(e.ctx(), "ana@example.com")
	if err := e.store.SetLocale(e.ctx(), u.User.ID, "ar"); err != nil {
		t.Fatal(err)
	}
	if st := e.browser().sendWith("/api/v1/password/forgot", `{"email":"ana@example.com"}`, map[string]string{localeHeader: "de", "Accept-Language": "de"}); st != 200 {
		t.Fatalf("forgot: %d", st)
	}
	m = e.mail.waitFor(t, "ana@example.com", "أعد تعيين كلمة مرورك")
	if !strings.Contains(m.HTML, `<html lang="ar" dir="rtl">`) || !strings.Contains(m.HTML, `<body dir="rtl"`) {
		t.Errorf("Arabic email HTML:\n%s", m.HTML)
	}
	// With no page and no choice (an admin's invite): the realm's default.
	if _, _, _, err := e.gh.Invite(e.ctx(), "new@example.com", "New"); err != nil {
		t.Fatal(err)
	}
	e.mail.waitFor(t, "new@example.com", "You're invited")
}

func TestEmailDefaultLocale(t *testing.T) {
	t.Parallel()
	e := newEnv(t, accountsYAML+"i18n: {default_locale: es}\n")
	if _, _, _, err := e.gh.Invite(e.ctx(), "new@example.com", "New"); err != nil {
		t.Fatal(err)
	}
	m := e.mail.waitFor(t, "new@example.com", "Te han invitado")
	if !strings.Contains(m.Body, "caduca en ") {
		t.Errorf("duration: %s", m.Body)
	}
}

func TestMailDurations(t *testing.T) {
	en := composer(nil).mailText(nil, nil)
	for d, want := range map[time.Duration]string{
		72 * time.Hour: "3 days", time.Hour: "an hour", 3 * time.Hour: "3 hours", 15 * time.Minute: "15 minutes",
		time.Minute: "a minute", 90 * time.Second: "90 seconds",
	} {
		if got := en.duration(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}

// Themes override messages in every language, or in one.
func TestThemeLocaleStrings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "cairn"), 0o755)
	os.WriteFile(filepath.Join(dir, "cairn", "theme.json"), []byte(`{
  "name": "Cairn",
  "strings": {
    "login.title": "Sign in to Cairn",
    "app.name": "Cairn",
    "de": {"login.title": "Bei Cairn anmelden", "mail.footer_link": "Link zum Kopieren:"},
    "pt-br": {"login.title": "Entrar no Cairn"}
  }
}`), 0o644)
	os.MkdirAll(filepath.Join(dir, "child"), 0o755)
	os.WriteFile(filepath.Join(dir, "child", "theme.json"), []byte(`{"extends": "cairn", "strings": {"de": {"app.name": "Cairn DE"}}}`), 0o644)
	e := newEnv(t, accountsYAML+"ui: {themes_dir: "+dir+", theme: child}\n")

	res, err := http.Get(e.issuer + "/theme/child/theme.json")
	if err != nil {
		t.Fatal(err)
	}
	th := as[themeInfo](readReply(t, res))
	if th.Strings["login.title"] != "Sign in to Cairn" || th.Strings["app.name"] != "Cairn" {
		t.Errorf("strings: %v", th.Strings)
	}
	if th.Locales["de"]["login.title"] != "Bei Cairn anmelden" || th.Locales["de"]["app.name"] != "Cairn DE" || th.Locales["pt-BR"]["login.title"] != "Entrar no Cairn" {
		t.Errorf("locale strings: %v", th.Locales)
	}
	// Email uses the realm theme's overrides, the language's own over the plain ones.
	o := e.gh.themes.Get("child").Overrides("de")
	if got := e.gh.mailText(nil, nil).cat.T("mail.footer_link", o); got != "Link zum Kopieren:" {
		t.Errorf("mail override: %q", got)
	}
	b := e.browser()
	b.signup("pat@example.com")
	_, acct := b.account()
	b.call("PATCH", "/api/v1/account/profile", acct.CSRF, map[string]any{"locale": "de"})
	if st := b.sendWith("/api/v1/password/forgot", `{"email":"pat@example.com"}`, nil); st != 200 {
		t.Fatal("forgot")
	}
	m := e.mail.waitFor(t, "pat@example.com", "Setzen Sie Ihr Passwort zurück")
	if !strings.Contains(m.HTML, "Link zum Kopieren:") {
		t.Errorf("theme override in email:\n%s", m.HTML)
	}
}

func TestThemeLocaleStringsRejected(t *testing.T) {
	for name, body := range map[string]string{
		"unknown locale": `{"strings": {"tlh": {"login.title": "x"}}}`,
		"bad tag":        `{"strings": {"not a tag": {"login.title": "x"}}}`,
		"wrong shape":    `{"strings": {"login.title": 3}}`,
	} {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "bad"), 0o755)
		os.WriteFile(filepath.Join(dir, "bad", "theme.json"), []byte(body), 0o644)
		if _, err := theme.Load(dir); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

// The built UI's index.html has what localizePage and themePage rewrite.
func TestBuiltPageHasLanguageMarkers(t *testing.T) {
	b, err := fs.ReadFile(ui.FS(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{`<html lang="en">`, "<noscript>This page needs JavaScript.</noscript>", themeMarker, "<title>Sign in</title>"} {
		if !strings.Contains(string(b), marker) {
			t.Errorf("ui/dist/index.html lacks %s", marker)
		}
	}
}

// The built UI is self-contained: its stylesheets load fonts (Inter) and images from its own
// assets only, since the CSP allows 'self' and nothing else.
func TestBuiltUIIsSelfContained(t *testing.T) {
	fsys := ui.FS()
	sheets, _ := fs.Glob(fsys, "assets/*.css")
	if len(sheets) == 0 {
		t.Fatal("no stylesheet in ui/dist/assets")
	}
	urlRe := regexp.MustCompile(`url\(\s*['"]?([^'")]+)['"]?\s*\)`)
	fonts := 0
	for _, name := range sheets {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range urlRe.FindAllStringSubmatch(string(b), -1) {
			ref := m[1]
			if strings.HasPrefix(ref, "data:") {
				continue
			}
			if strings.Contains(ref, "//") {
				t.Errorf("%s loads %s from elsewhere", name, ref)
				continue
			}
			target := path.Join(path.Dir(name), ref)
			if _, err := fs.Stat(fsys, target); err != nil {
				t.Errorf("%s refers to %s, which isn't in ui/dist", name, ref)
			}
			if strings.HasSuffix(ref, ".woff2") {
				fonts++
			}
		}
	}
	if fonts == 0 {
		t.Error("the bundled stylesheet loads no woff2 font")
	}
}
