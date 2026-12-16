package verifier

import (
	"context"
	"testing"
	"time"
)

// Review 2, N6: a request that goes away while it is the one fetching the JWKS doesn't
// fail the fetch for everyone else.
func TestCancelledRequestDoesNotPoisonFetch(t *testing.T) {
	is := newIssuer(t)
	const aud = "https://api.example.com/mcp"
	v, _ := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: is.srv.URL})
	now := time.Now().Unix()
	good := is.sign(t, 0, "at+jwt", map[string]any{"iss": is.srv.URL, "aud": aud, "sub": "u1", "iat": now, "exp": now + 600})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Verify(ctx, good); err == nil {
		t.Fatal("cancelled request verified")
	}
	if _, err := v.Verify(context.Background(), good); err != nil {
		t.Fatalf("valid token refused after a cancelled request: %v", err)
	}
}
