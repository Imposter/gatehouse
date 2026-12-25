package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream"
)

// discovery answers every issuer's discovery document, as a transport.
type discovery struct{}

func (discovery) RoundTrip(r *http.Request) (*http.Response, error) {
	issuer := strings.TrimSuffix("https://"+r.URL.Host+r.URL.Path, "/.well-known/openid-configuration")
	doc, _ := json.Marshal(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(doc))), Request: r}, nil
}

// What each kind of provider is asked for a fresh sign-in, and PKCE.
func TestLoginRequests(t *testing.T) {
	cfg, err := config.Parse([]byte(`issuer: https://id.example.com
upstreams:
  - {id: preset, preset: google, client_id: a, client_secret: b}
  - {id: issuer, issuer: "https://accounts.google.com", client_id: a, client_secret: b}
  - {id: other, issuer: "https://idp.example.com", client_id: a, client_secret: b}
  - {id: github, preset: github, client_id: a, client_secret: b}
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	type want struct{ prompt, maxAge, nonce string }
	for id, wants := range map[string]map[upstream.Ask]want{
		"preset": {upstream.AskNothing: {"", "", "n"}, upstream.AskAccount: {"select_account", "", "n"}, upstream.AskFresh: {"select_account", "", "n"}, upstream.AskFreshTime: {"select_account", "", "n"}},
		"issuer": {upstream.AskFreshTime: {"select_account", "", "n"}},
		"other":  {upstream.AskNothing: {"", "", "n"}, upstream.AskAccount: {"select_account", "", "n"}, upstream.AskFresh: {"login", "", "n"}, upstream.AskFreshTime: {"login", "0", "n"}},
		"github": {upstream.AskFreshTime: {"", "", ""}},
	} {
		redirect := cfg.URL("/callback/" + id)
		p, err := New(context.Background(), cfg.Upstream(id), Options{RedirectURL: redirect, HTTP: &http.Client{Transport: discovery{}}})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		for ask, w := range wants {
			u, err := url.Parse(p.LoginURL(upstream.Request{State: "s", Nonce: "n", Verifier: strings.Repeat("v", 43), Ask: ask}))
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if got := (want{q.Get("prompt"), q.Get("max_age"), q.Get("nonce")}); got != w {
				t.Errorf("%s, ask %d: %+v, want %+v", id, ask, got, w)
			}
			if q.Get("state") != "s" || q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != redirect {
				t.Errorf("%s: %s", id, u)
			}
		}
	}
	if up := cfg.Upstream("preset"); fmt.Sprint(up.Name, up.Scopes) != "Google[openid email profile]" {
		t.Errorf("google preset: %+v", up)
	}
}
