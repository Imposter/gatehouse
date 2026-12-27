package server

import (
	"bytes"
	"encoding/json"
	"html"
	"io/fs"
	"mime"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Imposter/gatehouse/internal/i18n"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/theme"
)

// The themes, served to the pages. Loading them is in internal/theme.
//
// A page arrives with its theme: the server knows which one applies, so it puts the theme's
// stylesheet in the page's head (the browser paints nothing before it), and its name, logo
// and strings beside it. Were the UI to look the theme up itself, it would first show the
// built-in colours and name.

// pageInteraction is the interaction a UI page is about (?i=), when it is this browser's;
// else nil.
func (s *Server) pageInteraction(r *http.Request) *store.Interaction {
	id := r.URL.Query().Get("i")
	if id == "" {
		return nil
	}
	ix, err := s.store.PendingInteraction(r.Context(), id)
	if err != nil || ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		return nil
	}
	return ix
}

// pageTheme is the theme of a UI page: the one its interaction's app or resource picks,
// else ui.theme.
func (s *Server) pageTheme(r *http.Request, ix *store.Interaction) *theme.Theme {
	if ix == nil {
		return s.themes.Get(s.cfg().UI.Theme)
	}
	var cl *client
	if ix.Params.ClientID != "" {
		cl, _ = s.interactionClient(r.Context(), ix.Params.ClientID)
	}
	return s.themes.Get(s.themeFor(cl, s.cfg().Resource(ix.Params.Resource)))
}

// themeMarker is where the UI's index.html says it takes a theme from the server. A page
// without it (another build, in ui.dir) is left alone.
const themeMarker = `<meta name="gh-theme" />`

// themePage writes a theme into the UI's index.html: its stylesheet, icon and title, its
// data for the app, and hints to load its logo and font early.
func (s *Server) themePage(page []byte, t *theme.Theme, locale string) []byte {
	if !bytes.Contains(page, []byte(themeMarker)) {
		return page
	}
	page = bytes.Replace(page, []byte(themeMarker), nil, 1)
	info := s.themeInfo(t)
	if cat := i18n.Get(locale); cat != nil {
		title := html.EscapeString(cat.T("app.name", t.Overrides(locale)))
		page = bytes.Replace(page, []byte("<title>Sign in</title>"), []byte("<title>"+title+"</title>"), 1)
		if locale != i18n.Source {
			// The app fetches its messages; start now.
			page = addToHead(page, []byte(`<link rel="preload" as="fetch" crossorigin href="`+html.EscapeString(s.catalogURL(cat))+`">`))
		}
	}
	var b strings.Builder
	link := func(attrs, href string) {
		if href != "" {
			b.WriteString("<link " + attrs + ` href="` + html.EscapeString(href) + `">`)
		}
	}
	// After the UI's own stylesheet, so the theme's rules win.
	link(`rel="stylesheet" data-gh-theme`, info.Stylesheet)
	link(`rel="icon"`, info.Favicon)
	switch {
	case info.LogoDark != "" && info.LogoDark != info.Logo:
		link(`rel="preload" as="image" media="(prefers-color-scheme: dark)"`, info.LogoDark)
		link(`rel="preload" as="image" media="not all and (prefers-color-scheme: dark)"`, info.Logo)
	default:
		link(`rel="preload" as="image"`, info.Logo)
	}
	if strings.HasPrefix(strings.TrimLeft(t.File.Tokens["font-family"], `"' `), "Inter") {
		if m, _ := fs.Glob(s.ui, "assets/inter-latin-wght-normal-*.woff2"); len(m) == 1 {
			link(`rel="preload" as="font" type="font/woff2" crossorigin`, "./"+m[0])
		}
	}
	// JSON with <, > and & escaped, so it can't end the element. It is data, not script:
	// the CSP still allows no inline script.
	data, _ := json.Marshal(info)
	b.WriteString(`<script type="application/json" id="gh-theme">` + string(data) + `</script>`)
	return addToHead(page, []byte(b.String()))
}

func (s *Server) handleThemeCSS(w http.ResponseWriter, r *http.Request) {
	t := s.themes.Get(r.PathValue("name"))
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	if v := r.URL.Query().Get("v"); v != "" && v == t.Version {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	s.writeText(w, r, "theme/"+t.ID, t.CSS)
}

func (s *Server) handleThemeJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/json")
	writeJSONPublic(w, s.themeInfo(s.themes.Get(r.PathValue("name"))))
}

// themeInfo is what the UI needs to know of a theme.
func (s *Server) themeInfo(t *theme.Theme) themeInfo {
	asset := func(name string) string {
		if name == "" {
			return ""
		}
		return s.cfg().URL("/theme/" + t.ID + "/assets/" + name)
	}
	return themeInfo{
		ID:         t.ID,
		Name:       t.File.Name,
		Logo:       asset(t.File.Logo),
		LogoDark:   asset(t.File.LogoDark),
		Favicon:    asset(t.File.Favicon),
		Stylesheet: s.cfg().URL("/theme/"+t.ID+"/theme.css") + "?v=" + t.Version,
		Strings:    t.File.Strings.All,
		Locales:    t.File.Strings.ByLocale,
	}
}

// themeInfo is a theme as the UI loads it.
type themeInfo struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Logo       string            `json:"logo"`
	LogoDark   string            `json:"logo_dark"`
	Favicon    string            `json:"favicon"`
	Stylesheet string            `json:"stylesheet"`
	Strings    map[string]string `json:"strings"` // open-ended: message id -> text, every language
	// Locales are overrides for one language each, over Strings.
	Locales map[string]map[string]string `json:"locale_strings,omitempty"` // open-ended: locale -> message id -> text
}

func (s *Server) handleThemeAsset(w http.ResponseWriter, r *http.Request) {
	t := s.themes.Get(r.PathValue("name"))
	name := r.PathValue("file")
	b, ok := t.Asset(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctype := mime.TypeByExtension(filepath.Ext(name))
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	// SVGs are served as images but can contain script; this keeps them inert.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.Write(b)
}
