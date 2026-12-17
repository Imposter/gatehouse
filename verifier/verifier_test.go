package verifier

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type issuer struct {
	srv  *httptest.Server
	keys []*rsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	is := &issuer{}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	is.keys = []*rsa.PrivateKey{k}
	is.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var set jose.JSONWebKeySet
		for i, k := range is.keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.PublicKey, KeyID: string(rune('a' + i)), Algorithm: "RS256", Use: "sig"})
		}
		json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) sign(t *testing.T, key int, typ string, claims map[string]any) string {
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: is.keys[key], KeyID: string(rune('a' + key))}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (is *issuer) signAlg(t *testing.T, key int, alg jose.SignatureAlgorithm, typ string, claims map[string]any) string {
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: is.keys[key], KeyID: string(rune('a' + key))}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := jwt.Signed(s).Claims(claims).Serialize()
	return tok
}

func TestVerify(t *testing.T) {
	is := newIssuer(t)
	const aud = "https://api.example.com/mcp"
	v, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL})
	now := time.Now().Unix()
	good := map[string]any{"iss": is.srv.URL, "aud": aud, "sub": "u1", "iat": now, "exp": now + 600, "scope": "mcp:tools", "roles": []string{"admin"}}
	with := func(k string, val any) map[string]any {
		m := map[string]any{}
		for kk, vv := range good {
			m[kk] = vv
		}
		if val == nil {
			delete(m, k)
		} else {
			m[k] = val
		}
		return m
	}
	c, err := v.Verify(context.Background(), is.sign(t, 0, "at+jwt", good))
	if err != nil || c.Subject != "u1" || !c.HasScope("mcp:tools") || !c.HasRole("admin") {
		t.Fatalf("good token: %v %+v", err, c)
	}
	bad := map[string]string{
		"id token typ":    is.sign(t, 0, "JWT", good),
		"other audience":  is.sign(t, 0, "at+jwt", with("aud", "https://api.example.com/other")),
		"audience prefix": is.sign(t, 0, "at+jwt", with("aud", "https://api.example.com")),
		"other issuer":    is.sign(t, 0, "at+jwt", with("iss", "https://evil.example.com")),
		"expired":         is.sign(t, 0, "at+jwt", with("exp", now-120)),
		"no exp":          is.sign(t, 0, "at+jwt", with("exp", nil)),
		"not yet valid":   is.sign(t, 0, "at+jwt", with("nbf", now+600)),
		"garbage":         "a.b.c",
	}
	for name, tok := range bad {
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Key rotation: a token signed with a new key is accepted after a JWKS refetch.
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	is.keys = append(is.keys, k2)
	v.fetchedAt = time.Now().Add(-time.Minute)
	v.attemptAt = v.fetchedAt
	if _, err := v.Verify(context.Background(), is.sign(t, 1, "at+jwt", good)); err != nil {
		t.Errorf("rotated key: %v", err)
	}
}

func TestMiddleware(t *testing.T) {
	is := newIssuer(t)
	v, _ := New(Config{Issuer: is.srv.URL, Audience: "https://api.example.com/mcp", JWKSURL: is.srv.URL})
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), "mcp:tools")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/mcp", nil))
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != `Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp"` {
		t.Errorf("%d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	now := time.Now().Unix()
	tok := is.sign(t, 0, "at+jwt", map[string]any{"iss": is.srv.URL, "aud": "https://api.example.com/mcp", "sub": "u", "exp": now + 60, "scope": "other"})
	req := httptest.NewRequest("GET", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("missing scope: %d", rec.Code)
	}
}

// Client credentials tokens (no user) are refused unless the resource accepts them, and a
// certificate-bound token needs its certificate.
func TestClientTokensAndBinding(t *testing.T) {
	is := newIssuer(t)
	const aud = "https://api.example.com/billing"
	now := time.Now().Unix()
	clientTok := is.sign(t, 0, "at+jwt", map[string]any{"iss": is.srv.URL, "aud": aud, "sub": "worker", "client_id": "worker", "iat": now, "exp": now + 600})
	v, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL})
	if _, err := v.Verify(context.Background(), clientTok); err == nil {
		t.Error("a client token was accepted by default")
	}
	v2, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL, AcceptClientTokens: true})
	c, err := v2.Verify(context.Background(), clientTok)
	if err != nil || !c.IsClient() {
		t.Fatalf("AcceptClientTokens: %v %+v", err, c)
	}
	userTok := is.sign(t, 0, "at+jwt", map[string]any{"iss": is.srv.URL, "aud": aud, "sub": "u1", "client_id": "web", "grant_id": "g1", "iat": now, "exp": now + 600})
	if c, err := v.Verify(context.Background(), userTok); err != nil || c.IsClient() {
		t.Errorf("user token: %v %+v", err, c)
	}

	cert := &x509.Certificate{Raw: []byte("certificate bytes")}
	sum := sha256.Sum256(cert.Raw)
	bound := is.sign(t, 0, "at+jwt", map[string]any{"iss": is.srv.URL, "aud": aud, "sub": "worker", "client_id": "worker", "iat": now, "exp": now + 600,
		"cnf": map[string]any{"x5t#S256": base64.RawURLEncoding.EncodeToString(sum[:])}})
	var presented *x509.Certificate
	v3, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL, AcceptClientTokens: true,
		ClientCertificate: func(*http.Request) *x509.Certificate { return presented }})
	h := v3.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	call := func() int {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer "+bound)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := call(); got != 401 {
		t.Errorf("bound token without a certificate: %d", got)
	}
	presented = &x509.Certificate{Raw: []byte("another certificate")}
	if got := call(); got != 401 {
		t.Errorf("bound token with another certificate: %d", got)
	}
	presented = cert
	if got := call(); got != 204 {
		t.Errorf("bound token with its certificate: %d", got)
	}
}
