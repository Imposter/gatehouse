package server

import (
	"io/fs"
	"net/http"
	"os"
	"path"
	"slices"
)

// fontTypes are the content types of the font files the UI bundles (Inter, served from
// /ui/assets/ and /admin/assets/, since the CSP allows fonts from 'self' only).
var fontTypes = map[string]string{".woff2": "font/woff2", ".woff": "font/woff"}

// The UI's pages. All are one level below /ui/ so the app can use relative asset URLs
// whatever the issuer's path is.
var uiPages = []string{"login", "signup", "forgot", "reset", "verify", "consent", "account", "logout", "logged-out", "error", "device", "organization", "email-login", "actions"}

// captchaPages are the UI pages that may render a captcha widget.
var captchaPages = []string{"login", "signup", "forgot", "device"}

func osDirFS(dir string) fs.FS { return os.DirFS(dir) }

func (s *Server) handleUIPage(w http.ResponseWriter, r *http.Request) {
	page := r.PathValue("page")
	if page == "" {
		http.Redirect(w, r, s.cfg().URL("/account"), http.StatusSeeOther)
		return
	}
	if !slices.Contains(uiPages, page) {
		http.NotFound(w, r)
		return
	}
	s.handleUIPageNamed(w, r, page)
}

// handleUIPageNamed serves the UI's index.html for a page.
func (s *Server) handleUIPageNamed(w http.ResponseWriter, r *http.Request, page string) {
	if s.ui == nil {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(s.ui, "index.html")
	if err != nil {
		http.Error(w, "UI is not built", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if s.captcha != nil && slices.Contains(captchaPages, page) {
		// Only the pages that may show the widget allow the provider's origins.
		w.Header().Set("Content-Security-Policy", captchaCSP(&s.cfg().Captcha))
	}
	w.Write(s.localizePage(w, r, b))
}

func (s *Server) handleUIAsset(w http.ResponseWriter, r *http.Request) {
	if s.ui == nil {
		http.NotFound(w, r)
		return
	}
	name := "assets/" + r.PathValue("file")
	if !fs.ValidPath(name) {
		http.NotFound(w, r)
		return
	}
	if st, err := fs.Stat(s.ui, name); err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	// Vite puts a content hash in every asset name, so they can be cached forever.
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	// The bundled fonts: Go's built-in MIME table lacks them, and the host's may too.
	if ct, ok := fontTypes[path.Ext(name)]; ok {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeFileFS(w, r, s.ui, name)
}
