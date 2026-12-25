package server

import (
	"net/url"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
)

const (
	noPKCESecret   = "gitea-secret-value"
	noPKCERedirect = "https://git.example.com/user/oauth2/gatehouse/callback"
)

// withoutPKCE drops the PKCE parameters from an authorization URL, as an app that doesn't
// support PKCE sends it.
func withoutPKCE(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Del("code_challenge")
	q.Del("code_challenge_method")
	u.RawQuery = q.Encode()
	return u.String()
}

// pkce: optional lets a confidential client sign in without a challenge; one it sends is
// still checked, and every other client still needs one.
func TestPKCEOptional(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "clients+:\n"+`  - client_id: gitea
    name: Gitea
    secret_hash: "`+config.HashSecret(noPKCESecret)+`"
    redirect_uris: [`+noPKCERedirect+`]
    access: {any_user: true}
    first_party: true
    pkce: optional
`)
	b := e.browser()
	redeem := func(a *authReq, code string, verifier *string) (int, tokenReply) {
		t.Helper()
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {a.redirect}}
		if verifier != nil {
			form.Set("code_verifier", *verifier)
		}
		return e.requestToken(form, "gitea", noPKCESecret)
	}
	noChallenge := func() (*authReq, string) {
		t.Helper()
		a := &authReq{clientID: "gitea", redirect: noPKCERedirect, scope: "openid email profile", nonce: "n-gitea"}
		return a, e.codeFrom(b.follow(withoutPKCE(t, e.authorizeURL(a))), a)
	}
	withChallenge := func() (*authReq, string) {
		t.Helper()
		a := &authReq{clientID: "gitea", redirect: noPKCERedirect, scope: "openid"}
		return a, e.codeFrom(b.follow(e.authorizeURL(a)), a)
	}

	t.Run("without a challenge", func(t *testing.T) {
		a, code := noChallenge()
		st, tok := redeem(a, code, nil)
		if st != 200 || tok.IDToken == "" || tok.AccessToken == "" {
			t.Fatalf("%d %v", st, tok)
		}
		if id := idtClaims(t, tok.IDToken); id.Audience != "gitea" || id.Nonce != "n-gitea" {
			t.Errorf("id token %v", id)
		}
	})
	t.Run("without a challenge, the secret is still needed", func(t *testing.T) {
		a, code := noChallenge()
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {a.redirect}}
		if st, out := e.requestToken(form, "gitea", "wrong"); st != 401 || out.Error != "invalid_client" {
			t.Errorf("wrong secret: %d %v", st, out)
		}
		form.Set("client_id", "gitea")
		if st, out := e.requestToken(form, "", ""); st != 401 || out.Error != "invalid_client" {
			t.Errorf("no secret: %d %v", st, out)
		}
	})
	t.Run("a verifier for a code without a challenge is refused", func(t *testing.T) {
		// RFC 9700 §2.1.1: a PKCE downgrade.
		a, code := noChallenge()
		if st, out := redeem(a, code, &a.verifier); st != 400 || out.Error != "invalid_grant" {
			t.Errorf("%d %v", st, out)
		}
		empty := ""
		a, code = noChallenge()
		if st, out := redeem(a, code, &empty); st != 400 || out.Error != "invalid_grant" {
			t.Errorf("empty verifier: %d %v", st, out)
		}
	})
	t.Run("with a challenge, the verifier is required", func(t *testing.T) {
		a, code := withChallenge()
		if st, out := redeem(a, code, nil); st != 400 || out.Error != "invalid_grant" {
			t.Errorf("no verifier: %d %v", st, out)
		}
		a, code = withChallenge()
		wrong, _ := pkce()
		if st, out := redeem(a, code, &wrong); st != 400 || out.Error != "invalid_grant" {
			t.Errorf("wrong verifier: %d %v", st, out)
		}
		a, code = withChallenge()
		if st, out := redeem(a, code, &a.verifier); st != 200 || out.AccessToken == "" {
			t.Errorf("right verifier: %d %v", st, out)
		}
	})
	t.Run("a challenge sent is checked", func(t *testing.T) {
		errAt := func(a *authReq) string {
			t.Helper()
			res := b.get(e.authorizeURL(a))
			loc, _ := url.Parse(res.Header.Get("Location"))
			return loc.Query().Get("error")
		}
		for name, extra := range map[string]url.Values{
			"plain":                {"code_challenge_method": {"plain"}},
			"no method":            {"code_challenge_method": {""}},
			"malformed":            {"code_challenge": {"short"}},
			"method, no challenge": {"code_challenge": {""}},
		} {
			if got := errAt(&authReq{clientID: "gitea", redirect: noPKCERedirect, extra: extra}); got != "invalid_request" {
				t.Errorf("%s: %q", name, got)
			}
		}
	})
	t.Run("other clients still need PKCE", func(t *testing.T) {
		for _, a := range []*authReq{
			{clientID: "web", redirect: webRedirect, scope: "openid"},                                         // confidential, default
			{clientID: "spa", redirect: "https://spa.example.com/cb", scope: "openid", resource: resourceURL}, // public
		} {
			res := b.get(withoutPKCE(t, e.authorizeURL(a)))
			loc, _ := url.Parse(res.Header.Get("Location"))
			if q := loc.Query(); q.Get("error") != "invalid_request" || q.Get("error_description") != "PKCE code_challenge is required" {
				t.Errorf("%s: %s", a.clientID, loc)
			}
		}
	})
	t.Run("pushed request without a challenge", func(t *testing.T) {
		a := &authReq{clientID: "gitea", redirect: noPKCERedirect, scope: "openid"}
		form := e.pushForm(a)
		form.Del("code_challenge")
		form.Del("code_challenge_method")
		st, out, _ := e.call("POST", "/par", form, "gitea", noPKCESecret, nil)
		if st != 201 || out.RequestURI == "" {
			t.Fatalf("push: %d %+v", st, out)
		}
		code := e.codeFrom(b.follow(e.issuer+"/authorize?"+url.Values{"client_id": {"gitea"}, "request_uri": {out.RequestURI}}.Encode()), a)
		if st, tok := redeem(a, code, nil); st != 200 {
			t.Errorf("token: %d %v", st, tok)
		}
	})
	t.Run("discovery still advertises S256 only", func(t *testing.T) {
		_, disc := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
		if m := as[metadata](disc).CodeChallengeMethodsSupported; len(m) != 1 || m[0] != "S256" {
			t.Errorf("code_challenge_methods_supported %v", m)
		}
	})
}
