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
	"strings"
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

// tokenClaims is what the tests sign: the registered claims and Gatehouse's own, each left
// out when unset so a test can drop one.
type tokenClaims struct {
	jwt.Claims
	Scope        string        `json:"scope,omitempty"`
	Roles        []string      `json:"roles,omitempty"`
	ClientID     string        `json:"client_id,omitempty"`
	GrantID      string        `json:"grant_id,omitempty"`
	Confirmation *Confirmation `json:"cnf,omitempty"`
	AuthTime     int64         `json:"auth_time,omitempty"`
	ACR          string        `json:"acr,omitempty"`
	AMR          []string      `json:"amr,omitempty"`
}

func at(unix int64) *jwt.NumericDate { return jwt.NewNumericDate(time.Unix(unix, 0)) }

func (is *issuer) sign(t *testing.T, key int, typ string, claims tokenClaims) string {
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

func (is *issuer) signAlg(t *testing.T, key int, alg jose.SignatureAlgorithm, typ string, claims tokenClaims) string {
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
	good := tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "u1", IssuedAt: at(now), Expiry: at(now + 600)},
		Scope: "mcp:tools", Roles: []string{"admin"}}
	with := func(change func(*tokenClaims)) tokenClaims {
		c := good
		change(&c)
		return c
	}
	c, err := v.Verify(context.Background(), is.sign(t, 0, "at+jwt", good))
	if err != nil || c.Subject != "u1" || !c.HasScope("mcp:tools") || !c.HasRole("admin") {
		t.Fatalf("good token: %v %+v", err, c)
	}
	if c.SecondFactor() {
		t.Errorf("a token without amr shows a second factor: %v", c.AMR)
	}
	for amr, want := range map[string]bool{"pwd": false, "fed": false, "pwd otp mfa": true, "hwk user mfa": true} {
		c, err := v.Verify(context.Background(), is.sign(t, 0, "at+jwt", with(func(c *tokenClaims) { c.AMR = strings.Fields(amr) })))
		if err != nil || c.SecondFactor() != want {
			t.Errorf("amr %q: %v, second factor %v", amr, err, c != nil && c.SecondFactor())
		}
	}
	bad := map[string]string{
		"id token typ":    is.sign(t, 0, "JWT", good),
		"other audience":  is.sign(t, 0, "at+jwt", with(func(c *tokenClaims) { c.Audience = jwt.Audience{"https://api.example.com/other"} })),
		"audience prefix": is.sign(t, 0, "at+jwt", with(func(c *tokenClaims) { c.Audience = jwt.Audience{"https://api.example.com"} })),
		"other issuer":    is.sign(t, 0, "at+jwt", with(func(c *tokenClaims) { c.Issuer = "https://evil.example.com" })),
		"expired":         is.sign(t, 0, "at+jwt", with(func(c *tokenClaims) { c.Expiry = at(now - 120) })),
		"no exp":          is.sign(t, 0, "at+jwt", with(func(c *tokenClaims) { c.Expiry = nil })),
		"not yet valid":   is.sign(t, 0, "at+jwt", with(func(c *tokenClaims) { c.NotBefore = at(now + 600) })),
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
	tok := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{"https://api.example.com/mcp"}, Subject: "u", Expiry: at(now + 60)}, Scope: "other"})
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
	clientTok := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "worker", IssuedAt: at(now), Expiry: at(now + 600)}, ClientID: "worker"})
	v, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL})
	if _, err := v.Verify(context.Background(), clientTok); err == nil {
		t.Error("a client token was accepted by default")
	}
	v2, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL, AcceptClientTokens: true})
	c, err := v2.Verify(context.Background(), clientTok)
	if err != nil || !c.IsClient() {
		t.Fatalf("AcceptClientTokens: %v %+v", err, c)
	}
	userTok := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "u1", IssuedAt: at(now), Expiry: at(now + 600)}, ClientID: "web", GrantID: "g1"})
	if c, err := v.Verify(context.Background(), userTok); err != nil || c.IsClient() {
		t.Errorf("user token: %v %+v", err, c)
	}

	cert := &x509.Certificate{Raw: []byte("certificate bytes")}
	sum := sha256.Sum256(cert.Raw)
	bound := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "worker", IssuedAt: at(now), Expiry: at(now + 600)},
		ClientID: "worker", Confirmation: &Confirmation{X5tS256: base64.RawURLEncoding.EncodeToString(sum[:])}})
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

// RFC 9470: a token whose sign-in is too weak or too old gets
// insufficient_user_authentication, with what to ask for.
func TestStepUp(t *testing.T) {
	is := newIssuer(t)
	const aud = "https://api.example.com/mcp"
	v, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL})
	need := StepUp{ACRValues: []string{"strong", "mfa"}, MaxAge: 10 * time.Minute}
	h := v.Middleware(v.RequireStepUp(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), need))
	now := time.Now().Unix()
	call := func(acr string, authTime int64) *httptest.ResponseRecorder {
		tok := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "u", Expiry: at(now + 60)},
			GrantID: "g", ACR: acr, AuthTime: authTime})
		req := httptest.NewRequest("GET", "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := call("mfa", now-60); rec.Code != 200 {
		t.Errorf("good: %d", rec.Code)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"weak":  call("pwd", now-60),
		"none":  call("", now-60),
		"stale": call("strong", now-3600),
	} {
		want := `Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", error="insufficient_user_authentication", acr_values="strong mfa", max_age=600`
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != want {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	}
	c := &Claims{ACR: "mfa", AuthTime: now}
	if !c.HasACR("x", "mfa") || c.HasACR("x") || !c.AuthenticatedWithin(time.Minute) || (&Claims{}).AuthenticatedWithin(time.Hour) {
		t.Error("helpers")
	}
}
