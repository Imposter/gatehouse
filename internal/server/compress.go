package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
)

// The UI's scripts, stylesheets and catalogs are sent gzipped, to browsers that take it.
// Only these: they are the same for everyone and hold nothing secret, so their compressed
// size tells an attacker nothing (unlike an API response's, which could: BREACH).

// zipped is a text and its compressed form.
type zipped struct {
	sum [sha256.Size]byte // of the text
	gz  []byte            // nil when compressing doesn't make it smaller
}

// writeText writes a static text, compressed where the browser takes it. The caller has set
// its Content-Type and Cache-Control. The compressed form is kept under key until the text
// changes (a UI build in ui.dir can).
func (s *Server) writeText(w http.ResponseWriter, r *http.Request, key string, text []byte) {
	h := w.Header()
	h.Add("Vary", "Accept-Encoding")
	if acceptsGzip(r.Header.Values("Accept-Encoding")) {
		if gz := s.gzipped(key, text); gz != nil {
			h.Set("Content-Encoding", "gzip")
			text = gz
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(text)))
	w.Write(text)
}

func (s *Server) gzipped(key string, text []byte) []byte {
	sum := sha256.Sum256(text)
	if z, ok := s.zips.Load(key); ok && z.(*zipped).sum == sum {
		return z.(*zipped).gz
	}
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	zw.Write(text)
	zw.Close()
	z := &zipped{sum: sum}
	if b.Len() < len(text) {
		z.gz = b.Bytes()
	}
	s.zips.Store(key, z)
	return z.gz
}

// acceptsGzip reads an Accept-Encoding header (RFC 9110 section 12.5.3).
func acceptsGzip(values []string) bool {
	star := false
	for _, v := range strings.Split(strings.Join(values, ","), ",") {
		name, params, _ := strings.Cut(v, ";")
		ok := true
		if q, has := strings.CutPrefix(strings.ToLower(strings.ReplaceAll(params, " ", "")), "q="); has {
			f, err := strconv.ParseFloat(q, 64)
			ok = err == nil && f > 0
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip", "x-gzip":
			return ok
		case "*":
			star = ok
		}
	}
	return star
}
