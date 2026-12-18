package verifier

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

// Review 2, N6: a request that goes away while it is the one fetching the JWKS doesn't
// fail the fetch for everyone else.
func TestCancelledRequestDoesNotPoisonFetch(t *testing.T) {
	is := newIssuer(t)
	// A key set that takes a while, so the request is cancelled mid-fetch.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		is.srv.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(slow.Close)
	const aud = "https://api.example.com/mcp"
	v, err := New(Config{Issuer: is.srv.URL, Audience: aud, JWKSURL: slow.URL})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	good := is.sign(t, 0, "at+jwt", tokenClaims{Claims: jwt.Claims{Issuer: is.srv.URL, Audience: jwt.Audience{aud}, Subject: "u1", IssuedAt: at(now), Expiry: at(now + 600)}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := v.Verify(ctx, good); err == nil {
		t.Fatal("a request cancelled mid-fetch verified")
	}
	if _, err := v.Verify(context.Background(), good); err != nil {
		t.Fatalf("valid token refused after a cancelled request: %v", err)
	}
	// A request that had already gone away fails every time.
	gone, stop := context.WithCancel(context.Background())
	stop()
	if _, err := v.Verify(gone, good); err == nil {
		t.Fatal("an already cancelled request verified")
	}
}
