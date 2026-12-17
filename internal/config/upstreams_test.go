package config

import (
	"strings"
	"testing"
)

func parseUpstreams(t *testing.T, upstreams string) (*Config, error) {
	t.Helper()
	return Parse([]byte("issuer: https://auth.example.com\nupstreams:\n"+upstreams), t.TempDir())
}

func TestUpstreamPresets(t *testing.T) {
	c, err := parseUpstreams(t, `
  - {id: github, preset: github, client_id: a, client_secret: b}
  - {id: ghe, preset: github, name: Work, client_id: a, client_secret: b,
     authorization_endpoint: "https://ghe.example.com/login/oauth/authorize"}
  - {id: gitlab, preset: gitlab, client_id: a}
  - {id: x, preset: x, client_id: a, token_endpoint_auth_method: none}
  - {id: discord, preset: discord, client_id: a, client_secret: b}
  - {id: facebook, preset: facebook, client_id: a, client_secret: b, trust_email: true}
`)
	if err != nil {
		t.Fatal(err)
	}
	gh := c.Upstream("github")
	if !gh.IsOAuth2() || gh.Name != "GitHub" || gh.Claims.Subject != "id" || gh.EmailsEndpoint == "" ||
		gh.TokenEndpointAuthMethod != "client_secret_basic" || !gh.UsePKCE() || strings.Join(gh.Scopes, " ") != "read:user user:email" {
		t.Errorf("github preset: %+v", gh)
	}
	if ghe := c.Upstream("ghe"); ghe.Name != "Work" || ghe.AuthorizationEndpoint != "https://ghe.example.com/login/oauth/authorize" ||
		ghe.TokenEndpoint != gh.TokenEndpoint {
		t.Errorf("preset overrides: %+v", ghe)
	}
	if gl := c.Upstream("gitlab"); gl.IsOAuth2() || gl.Issuer != "https://gitlab.com" || len(gl.Scopes) != 3 {
		t.Errorf("gitlab preset: %+v", gl)
	}
	if x := c.Upstream("x"); x.Claims.Subject != "data.id" || x.ClientSecret != "" {
		t.Errorf("x preset: %+v", x)
	}
	// A preset doesn't change another upstream's copy of it.
	if c.Upstream("facebook").TokenEndpointAuthMethod != "client_secret_post" || c.Upstream("discord").TokenEndpointAuthMethod != "client_secret_basic" {
		t.Error("auth methods")
	}
}

func TestUpstreamRejects(t *testing.T) {
	const ep = "authorization_endpoint: https://p.example/a, token_endpoint: https://p.example/t, userinfo_endpoint: https://p.example/u"
	cases := map[string]string{
		"unknown preset":      "  - {id: a, preset: myspace, client_id: a, client_secret: b}\n",
		"preset type clash":   "  - {id: a, preset: github, type: oidc, client_id: a, client_secret: b}\n",
		"unknown type":        "  - {id: a, type: saml, issuer: https://p.example, client_id: a}\n",
		"oidc no issuer":      "  - {id: a, client_id: a}\n",
		"oidc with oauth2":    "  - {id: a, issuer: https://p.example, client_id: a, claims: {sub: id}}\n",
		"oauth2 with issuer":  "  - {id: a, type: oauth2, issuer: https://p.example, client_id: a, client_secret: b, " + ep + ", claims: {sub: id}}\n",
		"oauth2 no endpoint":  "  - {id: a, type: oauth2, client_id: a, client_secret: b, token_endpoint: https://p.example/t, userinfo_endpoint: https://p.example/u, claims: {sub: id}}\n",
		"oauth2 http":         "  - {id: a, type: oauth2, client_id: a, client_secret: b, " + strings.Replace(ep, "https://p.example/t", "http://p.example/t", 1) + ", claims: {sub: id}}\n",
		"oauth2 no sub":       "  - {id: a, type: oauth2, client_id: a, client_secret: b, " + ep + "}\n",
		"sub is email":        "  - {id: a, type: oauth2, client_id: a, client_secret: b, " + ep + ", claims: {sub: user.email}}\n",
		"sub is username":     "  - {id: a, type: oauth2, client_id: a, client_secret: b, " + ep + ", claims: {sub: login, preferred_username: login}}\n",
		"bad path":            "  - {id: a, type: oauth2, client_id: a, client_secret: b, " + ep + ", claims: {sub: \"data..id\"}}\n",
		"no secret":           "  - {id: a, type: oauth2, client_id: a, " + ep + ", claims: {sub: id}}\n",
		"public with secret":  "  - {id: a, type: oauth2, client_id: a, client_secret: b, token_endpoint_auth_method: none, " + ep + ", claims: {sub: id}}\n",
		"public without pkce": "  - {id: a, type: oauth2, client_id: a, token_endpoint_auth_method: none, pkce: false, " + ep + ", claims: {sub: id}}\n",
		"bad auth method":     "  - {id: a, type: oauth2, client_id: a, client_secret: b, token_endpoint_auth_method: private_key_jwt, " + ep + ", claims: {sub: id}}\n",
		"trust and verified":  "  - {id: a, type: oauth2, client_id: a, client_secret: b, trust_email: true, " + ep + ", claims: {sub: id, email: e, email_verified: v}}\n",
		"emails and mapping":  "  - {id: a, preset: github, client_id: a, client_secret: b, claims: {email: email}}\n",
	}
	for name, raw := range cases {
		if _, err := parseUpstreams(t, raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// http is fine on loopback (tests, local development).
	if _, err := parseUpstreams(t, "  - {id: a, type: oauth2, client_id: a, client_secret: b, authorization_endpoint: http://127.0.0.1:9/a, token_endpoint: http://localhost:9/t, userinfo_endpoint: \"http://[::1]:9/u\", claims: {sub: id}}\n"); err != nil {
		t.Error(err)
	}
}
