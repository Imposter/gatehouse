package server

import (
	"mime"
	"net/http"
	"path/filepath"
)

// The themes, served to the pages. Loading them is in internal/theme.

func (s *Server) handleThemeCSS(w http.ResponseWriter, r *http.Request) {
	t := s.themes.Get(r.PathValue("name"))
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write(t.CSS)
}

func (s *Server) handleThemeJSON(w http.ResponseWriter, r *http.Request) {
	t := s.themes.Get(r.PathValue("name"))
	asset := func(name string) string {
		if name == "" {
			return ""
		}
		return s.cfg().URL("/theme/" + t.ID + "/assets/" + name)
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Type", "application/json")
	writeJSONPublic(w, themeInfo{
		ID:         t.ID,
		Name:       t.File.Name,
		Logo:       asset(t.File.Logo),
		LogoDark:   asset(t.File.LogoDark),
		Favicon:    asset(t.File.Favicon),
		Stylesheet: s.cfg().URL("/theme/" + t.ID + "/theme.css"),
		Strings:    t.File.Strings.All,
		Locales:    t.File.Strings.ByLocale,
	})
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
