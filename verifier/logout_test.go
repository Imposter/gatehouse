package verifier

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// signMap signs any claims with the test issuer's first key (the typed helper can't
// leave out iat or add a nonce).
func signMap(t *testing.T, is *issuer, typ string, claims map[string]any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: is.keys[0], KeyID: "a"}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestVerifyLogout(t *testing.T) {
	is := newIssuer(t)
	v, _ := New(Config{Issuer: is.srv.URL, Audience: "cairn", JWKSURL: is.srv.URL})
	now := time.Now().Unix()
	good := map[string]any{"iss": is.srv.URL, "aud": "cairn", "sub": "u1", "sid": "s1", "iat": now, "exp": now + 120, "jti": "j1",
		"events": map[string]any{LogoutEvent: map[string]any{}}}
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
	c, err := v.VerifyLogout(context.Background(), signMap(t, is, "logout+jwt", good))
	if err != nil || c.Subject != "u1" || c.SessionID != "s1" || c.ID != "j1" {
		t.Fatalf("good token: %v %+v", err, c)
	}
	if _, err := v.VerifyLogout(context.Background(), signMap(t, is, "logout+jwt", with("sid", nil))); err != nil {
		t.Errorf("sub only: %v", err)
	}
	bad := map[string]string{
		"id token typ":     signMap(t, is, "JWT", good),
		"access token typ": signMap(t, is, "at+jwt", good),
		"other audience":   signMap(t, is, "logout+jwt", with("aud", "other")),
		"other issuer":     signMap(t, is, "logout+jwt", with("iss", "https://evil.example.com")),
		"expired":          signMap(t, is, "logout+jwt", with("exp", now-120)),
		"no iat":           signMap(t, is, "logout+jwt", with("iat", nil)),
		"old iat":          signMap(t, is, "logout+jwt", with("iat", now-3600)),
		"no events":        signMap(t, is, "logout+jwt", with("events", nil)),
		"other event":      signMap(t, is, "logout+jwt", with("events", map[string]any{"x": map[string]any{}})),
		"event not object": signMap(t, is, "logout+jwt", with("events", map[string]any{LogoutEvent: "yes"})),
		"nonce":            signMap(t, is, "logout+jwt", with("nonce", "n")),
	}
	noSubject := with("sub", nil)
	delete(noSubject, "sid")
	bad["no sub or sid"] = signMap(t, is, "logout+jwt", noSubject)
	for name, tok := range bad {
		if _, err := v.VerifyLogout(context.Background(), tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An access token is not a logout token, and a logout token is not an access token.
	if _, err := v.Verify(context.Background(), signMap(t, is, "logout+jwt", good)); err == nil {
		t.Error("Verify accepted a logout token")
	}
}

func TestLogoutHandler(t *testing.T) {
	is := newIssuer(t)
	v, _ := New(Config{Issuer: is.srv.URL, Audience: "cairn", JWKSURL: is.srv.URL})
	now := time.Now().Unix()
	tok := signMap(t, is, "logout+jwt", map[string]any{"iss": is.srv.URL, "aud": "cairn", "sub": "u1", "sid": "s1", "iat": now, "exp": now + 120, "jti": "j1",
		"events": map[string]any{LogoutEvent: map[string]any{}}})
	var ended []string
	h := v.LogoutHandler(func(_ context.Context, c *LogoutClaims) error { ended = append(ended, c.SessionID); return nil })
	post := func(token string) int {
		r := httptest.NewRequest("POST", "/bc", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Error("no Cache-Control: no-store")
		}
		return w.Code
	}
	if st := post(tok); st != http.StatusOK || len(ended) != 1 || ended[0] != "s1" {
		t.Errorf("good: %d %v", st, ended)
	}
	if st := post("a.b.c"); st != http.StatusBadRequest || len(ended) != 1 {
		t.Errorf("bad: %d %v", st, ended)
	}
}
