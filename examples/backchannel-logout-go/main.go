// A back-channel logout receiver: the endpoint a web app lists as its
// backchannel_logout_uri. Gatehouse POSTs a logout token there when a sign-in session the
// app got tokens from ends; the app ends its own session for that sid.
//
//	GATEHOUSE_ISSUER=https://auth.example.com CLIENT_ID=notes go run ./examples/backchannel-logout-go
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/Imposter/gatehouse/verifier"
)

// sessions stands in for the app's session store: when the app signs a user in, it keys
// its session by the ID token's sid (and remembers the sub).
type sessions struct {
	mu    sync.Mutex
	bySID map[string]string // sid -> the app's session ID
	bySub map[string][]string
}

func (s *sessions) end(_ context.Context, c *verifier.LogoutClaims) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.SessionID != "" {
		log.Printf("ending session %s of %s", s.bySID[c.SessionID], c.Subject)
		delete(s.bySID, c.SessionID)
		return nil
	}
	// No sid: every session of the user at this app.
	log.Printf("ending every session of %s", c.Subject)
	delete(s.bySub, c.Subject)
	return nil
}

func main() {
	// For a logout token the audience is the app's client_id.
	v, err := verifier.New(verifier.Config{Issuer: os.Getenv("GATEHOUSE_ISSUER"), Audience: os.Getenv("CLIENT_ID")})
	if err != nil {
		log.Fatal(err)
	}
	s := &sessions{bySID: map[string]string{}, bySub: map[string][]string{}}
	mux := http.NewServeMux()
	// No CSRF protection or cookies here: the token is the authentication.
	mux.Handle("POST /auth/backchannel-logout", v.LogoutHandler(s.end))
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = ":9001"
	}
	log.Printf("listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
