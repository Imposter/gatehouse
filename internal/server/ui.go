package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"io/fs"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/captcha"
)

// fontTypes are the content types of the font files the UI bundles (Inter, served from
// /ui/assets/ and /admin/assets/, since the CSP allows fonts from 'self' only).
var fontTypes = map[string]string{".woff2": "font/woff2", ".woff": "font/woff"}

// textTypes are the content types of the UI's text assets, which are sent compressed.
var textTypes = map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}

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
	csp := contentSecurityPolicy
	if s.captcha != nil && slices.Contains(captchaPages, page) {
		// Only the pages that may show the widget allow the provider's origins.
		csp = captcha.CSP(&s.cfg().Captcha)
	}
	nonce := styleNonce()
	w.Header().Set("Content-Security-Policy", withStyleNonce(csp, nonce))
	ix := s.pageInteraction(r)
	b, locale := s.localizePage(w, r, b, ix)
	w.Write(addStyleNonce(s.themePage(b, s.pageTheme(r, ix), locale), nonce))
}

// styleNonce is a fresh nonce for one page's <style> elements. The UI's components add a
// few at runtime (a dialog's scroll lock, which measures the scrollbar), so they can't be
// hashed; everything else stays in the stylesheet, and inline style attributes stay blocked.
func styleNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// withStyleNonce lets a policy's style-src take <style> elements that carry the nonce.
func withStyleNonce(csp, nonce string) string {
	return strings.Replace(csp, "style-src 'self'", "style-src 'self' 'nonce-"+nonce+"'", 1)
}

// addStyleNonce hands the nonce to the page, which gives it to the <style> elements it adds.
func addStyleNonce(page []byte, nonce string) []byte {
	return addToHead(page, []byte(`<meta name="gh-style-nonce" content="`+nonce+`">`))
}

// addToHead puts tags at the end of the page's head.
func addToHead(page, tags []byte) []byte {
	at := bytes.Index(page, []byte("</head>"))
	if at < 0 {
		// No head element: right after <html ...>, where the parser opens one.
		if h := bytes.Index(page, []byte("<html")); h >= 0 {
			if end := bytes.IndexByte(page[h:], '>'); end >= 0 {
				at = h + end + 1
			}
		}
	}
	if at < 0 {
		return page
	}
	return slices.Concat(page[:at], tags, page[at:])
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
	ext := path.Ext(name)
	if ct, ok := textTypes[ext]; ok {
		b, err := fs.ReadFile(s.ui, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ct)
		s.writeText(w, r, name, b)
		return
	}
	// The bundled fonts: Go's built-in MIME table lacks them, and the host's may too.
	if ct, ok := fontTypes[ext]; ok {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeFileFS(w, r, s.ui, name)
}
