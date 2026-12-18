package jwks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

type fakeTransport struct {
	mu     sync.Mutex
	hits   int
	status int
	ctype  string
	body   string
	header http.Header
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	h := http.Header{"Content-Type": {f.ctype}}
	for k, v := range f.header {
		h[k] = v
	}
	return &http.Response{StatusCode: f.status, Header: h, Body: io.NopCloser(strings.NewReader(f.body)), Request: r}, nil
}

func keySet(t *testing.T, kid string) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: kid, Algorithm: "ES256"}}})
	return string(raw)
}

func TestFetch(t *testing.T) {
	ctx := context.Background()
	tr := &fakeTransport{status: 200, ctype: "application/jwk-set+json", body: keySet(t, "a")}
	f := New(tr)
	hasB := func(s *jose.JSONWebKeySet) bool { return len(s.Key("b")) > 0 }
	set, err := f.Get(ctx, "https://keys.example.com/jwks", nil)
	if err != nil || len(set.Key("a")) != 1 {
		t.Fatalf("get: %v %v", err, set)
	}
	// Cached; an unknown key ID refetches only after 30 seconds.
	f.Get(ctx, "https://keys.example.com/jwks", hasB)
	if tr.hits != 1 {
		t.Errorf("hits %d", tr.hits)
	}
	f.sets["https://keys.example.com/jwks"].attemptAt = f.sets["https://keys.example.com/jwks"].attemptAt.Add(-refetchMin)
	tr.body = keySet(t, "b")
	if set, _ := f.Get(ctx, "https://keys.example.com/jwks", hasB); tr.hits != 2 || len(set.Key("b")) != 1 {
		t.Errorf("refetch: hits %d", tr.hits)
	}

	for name, bad := range map[string]*fakeTransport{
		"status":      {status: 404, ctype: "application/json", body: keySet(t, "a")},
		"html":        {status: 200, ctype: "text/html", body: keySet(t, "a")},
		"too large":   {status: 200, ctype: "application/json", body: `{"keys":[],"x":"` + strings.Repeat("a", maxBytes) + `"}`},
		"no keys":     {status: 200, ctype: "application/json", body: `{"keys":[]}`},
		"redirect":    {status: 302, ctype: "application/json", header: http.Header{"Location": {"https://elsewhere.example.com/"}}},
		"private key": {status: 200, ctype: "application/json", body: `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}]}`},
	} {
		if _, err := New(bad).Get(ctx, "https://keys.example.com/jwks", nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(tr).Get(ctx, "http://keys.example.com/jwks", nil); err == nil {
		t.Error("http jwks_uri fetched")
	}
}
