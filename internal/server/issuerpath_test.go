package server

import (
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/store/storetest"
)

// RFC 8414 path insertion: with issuer https://host/auth, metadata is at
// /.well-known/oauth-authorization-server/auth (and the OIDC form /auth/.well-known/...).
func TestIssuerWithPath(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Parse([]byte(`
issuer: https://id.example.com/auth
upstreams: [{id: g, issuer: "https://accounts.google.com", client_id: x, client_secret: y}]
`), dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(storetest.Database(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ks, _ := keys.Load(filepath.Join(dir, "keys"), cfg.Signing.Algs()[:1], cfg.Signing.Algs()[0], nil)
	gh, err := New(cfg, st, ks, Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/.well-known/oauth-authorization-server/auth",
		"/auth/.well-known/openid-configuration",
		"/.well-known/openid-configuration/auth",
	} {
		rec := httptest.NewRecorder()
		gh.ServeHTTP(rec, httptest.NewRequest("GET", "https://id.example.com"+p, nil))
		var m map[string]any
		json.Unmarshal(rec.Body.Bytes(), &m)
		if rec.Code != 200 || m["issuer"] != "https://id.example.com/auth" || m["token_endpoint"] != "https://id.example.com/auth/token" {
			t.Errorf("%s: %d %v", p, rec.Code, m)
		}
		if rec.Header().Get("Strict-Transport-Security") == "" {
			t.Error("no HSTS on an https issuer")
		}
	}
	rec := httptest.NewRecorder()
	gh.ServeHTTP(rec, httptest.NewRequest("GET", "https://id.example.com/.well-known/oauth-authorization-server", nil))
	if rec.Code != 404 {
		t.Errorf("root metadata for a path issuer: %d", rec.Code)
	}
}
