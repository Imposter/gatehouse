package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var themeDataRe = regexp.MustCompile(`<script type="application/json" id="gh-theme">(.*?)</script>`)

// page fetches a UI page and reads the theme in it.
func (b *browser) themedPage(path string) (string, themeInfo) {
	b.e.t.Helper()
	res, err := b.c.Get(b.e.issuer + path)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	m := themeDataRe.FindSubmatch(body)
	if m == nil {
		b.e.t.Fatalf("%s has no theme: %s", path, body)
	}
	var th themeInfo
	if err := json.Unmarshal(m[1], &th); err != nil {
		b.e.t.Fatal(err)
	}
	return string(body), th
}

// writeTheme makes a theme folder in dir.
func writeTheme(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name, "theme.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Every page arrives with its theme: ui.theme, or the one a sign-in's app picks, and only
// for the browser the sign-in belongs to.
func TestPageCarriesItsTheme(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTheme(t, dir, "brand", `{"name": "Brand </script><b>", "tokens": {"color-bg": "#101020"}, "strings": {"app.name": "Brand & Co", "de": {"app.name": "Marke"}}}`)
	writeTheme(t, dir, "shop", `{"name": "Shop", "tokens": {"font-family": "Georgia, serif"}}`)
	e := newEnv(t, accountsYAML+"ui: {themes_dir: "+dir+", theme: brand}\n")
	for i := range e.cfg.Clients {
		if e.cfg.Clients[i].ID == "web" {
			e.cfg.Clients[i].Theme = "shop"
		}
	}
	b := e.browser()

	for _, path := range []string{"/ui/forgot", "/ui/logged-out", "/ui/error?code=expired", "/ui/login?i=nope"} {
		body, th := b.themedPage(path)
		if th.ID != "brand" || th.Name != "Brand </script><b>" {
			t.Errorf("%s: theme %+v", path, th)
		}
		head, _, _ := strings.Cut(body, "</head>")
		if !strings.Contains(head, `<link rel="stylesheet" data-gh-theme href="`+th.Stylesheet+`">`) {
			t.Errorf("%s: no theme stylesheet in the head: %s", path, head)
		}
		if !strings.Contains(head, "<title>Brand &amp; Co</title>") || strings.Contains(body, themeMarker) || strings.Contains(body, "</script><b>") {
			t.Errorf("%s: %s", path, body)
		}
	}

	// A sign-in for an app with its own theme.
	u := b.follow(e.authorizeURL(webReq()))
	if u.Path != "/ui/login" {
		t.Fatalf("authorize went to %s", u)
	}
	if _, th := b.themedPage(u.RequestURI()); th.ID != "shop" {
		t.Errorf("the app's theme: %q", th.ID)
	}
	if _, th := e.browser().themedPage(u.RequestURI()); th.ID != "brand" {
		t.Errorf("another browser learns the app's theme: %q", th.ID)
	}
}

// The stylesheet's address changes with its content, so it may be kept for good.
func TestThemeStylesheetVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, th := e.browser().themedPage("/ui/forgot")
	for href, want := range map[string]string{
		th.Stylesheet:                             "immutable",
		e.issuer + "/theme/default/theme.css":     "max-age=300",
		e.issuer + "/theme/default/theme.css?v=x": "max-age=300",
	} {
		res, err := http.Get(href)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if cc := res.Header.Get("Cache-Control"); !strings.Contains(cc, want) {
			t.Errorf("%s: Cache-Control %q, want %s", href, cc, want)
		}
	}
}

// Another build (ui.dir) whose page doesn't ask for a theme stays as it is.
func TestPageWithoutThemeMarker(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	page := []byte("<html><head><title>Sign in</title></head></html>")
	if got := e.gh.themePage(page, e.gh.themes.Get("default"), "en"); string(got) != string(page) {
		t.Errorf("changed: %s", got)
	}
}

// Text assets are compressed for browsers that take it, and only the same bytes come back.
func TestAssetsAreCompressed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	get := func(path, accept string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", e.issuer+path, nil)
		req.Header.Set("Accept-Encoding", accept) // set, so Go's client doesn't unzip
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	for _, path := range []string{"/ui/assets/style-1.css", "/theme/default/theme.css", "/ui/locales/de.json"} {
		plain, want := get(path, "identity")
		if plain.StatusCode != 200 || plain.Header.Get("Content-Encoding") != "" || plain.Header.Get("Vary") != "Accept-Encoding" {
			t.Errorf("%s plain: %d %v", path, plain.StatusCode, plain.Header)
		}
		for range 2 { // made, then kept
			res, b := get(path, "br, gzip")
			if res.Header.Get("Content-Encoding") != "gzip" || len(b) >= len(want) {
				t.Fatalf("%s: %v, %d bytes of %d", path, res.Header, len(b), len(want))
			}
			zr, err := gzip.NewReader(strings.NewReader(string(b)))
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := io.ReadAll(zr); string(got) != string(want) {
				t.Errorf("%s: other content after unzipping", path)
			}
		}
	}
	// Too small to gain from it.
	if res, b := get("/ui/assets/app-1.js", "gzip"); res.Header.Get("Content-Encoding") != "" || string(b) != "console.log(1)" {
		t.Errorf("small script: %v %q", res.Header, b)
	}
	// API responses can hold secrets: never compressed (BREACH).
	if res, _ := get("/api/v1/config", "gzip"); res.Header.Get("Content-Encoding") != "" {
		t.Error("an API response is compressed")
	}
}

func TestAcceptsGzip(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]bool{
		"": false, "gzip": true, "br, GZIP;q=0.5": true, "gzip;q=0": false, "gzip; q=0.0, *": false, "*": true, "*;q=0": false, "br": false, "gzip;q=x": false,
	} {
		if got := acceptsGzip([]string{v}); got != want {
			t.Errorf("%q: %v", v, got)
		}
	}
}
