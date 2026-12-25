package server

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/otp"
)

const acrYAML = accountsYAML + `
acr:
  levels:
    - {value: "urn:test:pwd"}
    - {value: "urn:test:mfa", amr: [mfa]}
    - {value: "urn:test:hwk", amr: [hwk]}
`

func TestACRDiscoveryAndTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t, acrYAML)
	_, out := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	md := as[providerMetadata](out)
	if !slices.Equal(md.ACRValuesSupported, []string{"urn:test:pwd", "urn:test:mfa", "urn:test:hwk"}) || !md.ClaimsParameterSupported || !slices.Contains(md.ClaimsSupported, "acr") {
		t.Errorf("discovery: %v %v %v", md.ACRValuesSupported, md.ClaimsParameterSupported, md.ClaimsSupported)
	}
	b := e.browser()
	tok := b.signup("eve@example.com")
	if acr := idtClaims(t, tok.IDToken).ACR; acr != "urn:test:pwd" {
		t.Errorf("id token acr %q", acr)
	}
	if acr := atClaims(t, tok.AccessToken).ACR; acr != "urn:test:pwd" {
		t.Errorf("access token acr %q", acr)
	}

	// Without levels, no acr anywhere and nothing advertised.
	plain := newEnv(t, accountsYAML)
	_, out = fetchJSON(t, plain.issuer+"/.well-known/openid-configuration", "")
	if md := as[providerMetadata](out); md.ACRValuesSupported != nil || md.ClaimsParameterSupported {
		t.Errorf("advertised without levels: %+v", md.ACRValuesSupported)
	}
	if acr := idtClaims(t, plain.browser().signup("eve@example.com").IDToken).ACR; acr != "" {
		t.Errorf("acr without levels: %q", acr)
	}
}

// A session signed in with a password alone is stepped up with a second factor only.
func TestACRStepUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, acrYAML)
	b := e.browser()
	b.signup("eve@example.com")
	secret := b.enableTOTP()

	// prompt=none can't step up.
	silent := webReq()
	silent.prompt = "none"
	silent.extra = url.Values{"acr_values": {"urn:test:mfa"}}
	if u := b.follow(e.authorizeURL(silent)); u.Query().Get("error") != "interaction_required" {
		t.Errorf("prompt=none: %s", u)
	}

	a := webReq()
	a.scope = "openid email offline_access"
	a.extra = url.Values{"acr_values": {"urn:test:mfa urn:test:pwd"}}
	u := b.follow(e.authorizeURL(a))
	if u.Path != "/ui/login" {
		t.Fatalf("step-up: %s", u)
	}
	id := u.Query().Get("i")
	st, ix := b.interaction(id)
	if st != 200 || ix.Stage != "mfa" || !slices.Contains(ix.Methods, "totp") {
		t.Fatalf("step-up page: %d %+v", st, ix)
	}
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/mfa", ix.CSRF, map[string]any{"method": "totp", "code": otp.Code(secret, time.Now().Unix()/30+1)})
	if st != 200 {
		t.Fatalf("totp: %d %v", st, out)
	}
	tok := b.finish(out, a)
	idc := idtClaims(t, tok.IDToken)
	if idc.ACR != "urn:test:mfa" || !slices.Contains(idc.AMR, "pwd") || !slices.Contains(idc.AMR, "mfa") {
		t.Errorf("after step-up: acr %q amr %v", idc.ACR, idc.AMR)
	}
	// Refreshed tokens keep the level.
	if st, r := e.refreshTokens("web", tok.RefreshToken, ""); st != 200 || atClaims(t, r.AccessToken).ACR != "urn:test:mfa" {
		t.Errorf("refresh: %d %q", st, atClaims(t, r.AccessToken).ACR)
	}

	// Now the session has it: no second step.
	a2 := webReq()
	a2.extra = url.Values{"acr_values": {"urn:test:mfa"}}
	if u := b.follow(e.authorizeURL(a2)); u.Query().Get("code") == "" {
		t.Errorf("reached level asked again: %s", u)
	}
	// A voluntary level out of reach (no passkeys) is skipped; an essential one fails.
	a3 := webReq()
	a3.extra = url.Values{"acr_values": {"urn:test:hwk"}}
	if u := b.follow(e.authorizeURL(a3)); u.Query().Get("code") == "" {
		t.Errorf("voluntary out of reach: %s", u)
	}
	a4 := webReq()
	a4.extra = url.Values{"claims": {`{"id_token":{"acr":{"essential":true,"values":["urn:test:hwk"]}}}`}}
	if u := b.follow(e.authorizeURL(a4)); u.Query().Get("error") != "unmet_authentication_requirements" {
		t.Errorf("essential out of reach: %s", u)
	}
	a5 := webReq()
	a5.extra = url.Values{"claims": {`{"id_token":`}}
	if u := b.follow(e.authorizeURL(a5)); u.Query().Get("error") != "invalid_request" {
		t.Errorf("bad claims: %s", u)
	}
}

// require_acr on a client: a user without a second factor sets one up first.
func TestACRRequiredByClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t, acrYAML, "clients+:\n  - client_id: bank\n    name: Bank\n    secret_hash: "+config.HashSecret("bank-secret")+"\n    redirect_uris: [https://bank.example.com/cb]\n    access: {any_user: true}\n    first_party: true\n    require_acr: urn:test:mfa\n")
	b := e.browser()
	b.signup("eve@example.com")
	a := &authReq{clientID: "bank", redirect: "https://bank.example.com/cb", scope: "openid"}
	u := b.follow(e.authorizeURL(a))
	if u.Path != "/ui/actions" {
		t.Fatalf("no factor: %s", u)
	}
	_, out := b.call("GET", "/api/v1/interactions/"+u.Query().Get("i")+"/actions", "", nil)
	if acts := as[apiActions](out); !slices.Equal(acts.Actions, []string{"configure_mfa"}) {
		t.Errorf("actions %v", acts.Actions)
	}

	if _, err := config.Parse([]byte(strings.Replace(`issuer: https://id.example.com
local: {enabled: true}
acr: {levels: [{value: a}]}
clients: [{client_id: x, redirect_uris: ["https://x.example.com/cb"], access: {any_user: true}, require_acr: b}]
`, "\t", "", -1)), t.TempDir()); err == nil || !strings.Contains(err.Error(), "require_acr") {
		t.Errorf("unknown require_acr: %v", err)
	}
}

// Request objects may carry acr (acr_values, or an essential claims request).
func TestACRRequestObject(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "jar-1")
	e := newEnv(t, acrYAML, jarYAML(k, t))
	b := e.browser()
	b.signup("eve@example.com")
	a := &authReq{clientID: jarClient, redirect: "https://jar.example.com/cb", scope: "openid"}
	authz := func(req string) string {
		return e.issuer + "/authorize?" + url.Values{"client_id": {jarClient}, "request": {req}}.Encode()
	}
	essential := func(c *requestClaims) {
		c.ClaimsReq = &acrClaimsRequest{IDToken: &acrMembers{ACR: &acrRequest{Essential: true, Value: "urn:test:hwk"}}}
	}
	// Only a passkey reaches it, and the account has none yet: set one up first.
	if u := b.follow(authz(k.requestObject(t, e, a, essential))); u.Path != "/ui/actions" {
		t.Errorf("essential acr in a request object: %s", u)
	}
	ok := func(c *requestClaims) {
		c.ClaimsReq = &acrClaimsRequest{IDToken: &acrMembers{ACR: &acrRequest{Essential: true, Values: []string{"urn:test:pwd"}}}}
	}
	if u := b.follow(authz(k.requestObject(t, e, a, ok))); u.Query().Get("code") == "" {
		t.Errorf("reached acr in a request object: %s", u)
	}
}
