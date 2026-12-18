package verifier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/dpop"
)

type proofClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	ATH   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

var jtiN int

func makeProof(t *testing.T, k *ecdsa.PrivateKey, method, u, token string, change func(*proofClaims)) string {
	t.Helper()
	jtiN++
	c := proofClaims{JTI: "jti-" + strings.Repeat("x", jtiN), HTM: method, HTU: u, IAT: time.Now().Unix(), ATH: dpop.TokenHash(token)}
	if change != nil {
		change(&c)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, (&jose.SignerOptions{EmbedJWK: true}).WithType(dpop.Typ))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestDPoP(t *testing.T) {
	is := newIssuer(t)
	const aud = "https://api.example.com/notes"
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jkt, _ := dpop.Thumbprint(jose.JSONWebKey{Key: &k.PublicKey})
	now := time.Now().Unix()
	bound := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "u1", IssuedAt: at(now), Expiry: at(now + 600)},
		ClientID: "web", GrantID: "g", Confirmation: &Confirmation{JKT: jkt}})
	bearer := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "u1", IssuedAt: at(now), Expiry: at(now + 600)},
		ClientID: "web", GrantID: "g"})
	v, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL})
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if FromContext(r.Context()).DPoPKey() != jkt && FromContext(r.Context()).DPoPKey() != "" {
			t.Error("claims")
		}
		w.WriteHeader(204)
	}))
	const target = "https://api.example.com/notes/1"
	call := func(h http.Handler, scheme, token, proof string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", target, nil)
		req.Header.Set("Authorization", scheme+" "+token)
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	good := makeProof(t, k, "GET", target, bound, nil)
	if rec := call(h, "DPoP", bound, good); rec.Code != 204 {
		t.Fatalf("DPoP token with its proof: %d %v", rec.Code, rec.Header())
	}
	if rec := call(h, "DPoP", bound, good); rec.Code != 401 || !strings.Contains(strings.Join(rec.Header().Values("WWW-Authenticate"), "|"), `DPoP resource_metadata=`) {
		t.Errorf("replayed proof: %d %v", rec.Code, rec.Header())
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, c := range map[string]struct{ scheme, token, proof string }{
		"as bearer":   {"Bearer", bound, ""},
		"no proof":    {"DPoP", bound, ""},
		"another key": {"DPoP", bound, makeProof(t, other, "GET", target, bound, nil)},
		"wrong ath":   {"DPoP", bound, makeProof(t, k, "GET", target, "other", nil)},
		"wrong htu":   {"DPoP", bound, makeProof(t, k, "GET", "https://api.example.com/other", bound, nil)},
		"wrong htm":   {"DPoP", bound, makeProof(t, k, "POST", target, bound, nil)},
		"old":         {"DPoP", bound, makeProof(t, k, "GET", target, bound, func(c *proofClaims) { c.IAT = now - 3600 })},
		"unbound":     {"DPoP", bearer, makeProof(t, k, "GET", target, bearer, nil)},
	} {
		if rec := call(h, c.scheme, c.token, c.proof); rec.Code != 401 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := call(h, "Bearer", bearer, ""); rec.Code != 204 {
		t.Errorf("bearer token: %d", rec.Code)
	}

	// RequireDPoP refuses bearer tokens, and says so in the metadata.
	strict, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL, RequireDPoP: true,
		RequestURL: func(r *http.Request) string { return "https://public.example.com" + r.URL.Path }})
	sh := strict.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	if rec := call(sh, "Bearer", bearer, ""); rec.Code != 401 || strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Errorf("RequireDPoP with a bearer token: %d %v", rec.Code, rec.Header())
	}
	if rec := call(sh, "DPoP", bound, makeProof(t, k, "GET", "https://public.example.com/notes/1", bound, nil)); rec.Code != 204 {
		t.Errorf("RequestURL: %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	strict.MetadataHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	var md struct {
		Required bool     `json:"dpop_bound_access_tokens_required"`
		Algs     []string `json:"dpop_signing_alg_values_supported"`
	}
	json.Unmarshal(rec.Body.Bytes(), &md)
	if !md.Required || len(md.Algs) == 0 {
		t.Errorf("metadata %s", rec.Body)
	}
}

func TestMemoryReplayCache(t *testing.T) {
	c := NewMemoryReplayCache(2)
	until := time.Now().Add(time.Minute)
	if !c.Use("k", "1", until) || c.Use("k", "1", until) || !c.Use("k", "2", until) {
		t.Error("replay")
	}
	if c.Use("k", "3", until) {
		t.Error("a full cache accepted a new proof")
	}
	if !NewMemoryReplayCache(1).Use("k", "1", time.Now().Add(-time.Second)) {
		t.Error("first use")
	}
	exp := NewMemoryReplayCache(1)
	exp.Use("k", "1", time.Now().Add(-time.Second))
	if !exp.Use("k", "2", until) {
		t.Error("expired entries were not dropped")
	}
}
