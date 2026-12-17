package server

import (
	"net/url"
	"testing"

	"github.com/Imposter/gatehouse/internal/config"
)

// Token exchange (RFC 8693).

const (
	gatewaySecret = "gateway-secret-value"
	chainSecret   = "chain-secret-value"
	impSecret     = "imp-secret-value"
)

func exchangeYAML() []string {
	te := `"` + config.GrantTokenExchange + `"`
	return []string{
		"resources+:\n" + `  - url: ` + billingURL + `
    name: Billing
    scopes: [billing:read, billing:write]
    access: {any_user: true}
    introspection: {client_id: billing-api, secret_hash: "` + config.HashSecret(billingSecret) + `"}
`,
		"clients+:\n" + `  - client_id: gateway
    secret_hash: "` + config.HashSecret(gatewaySecret) + `"
    grant_types: [client_credentials, ` + te + `]
    scopes: [billing:read]
    resources: [` + billingURL + `]
    token_exchange: {from_clients: [web], resources: [` + billingURL + `]}
  - client_id: chain
    secret_hash: "` + config.HashSecret(chainSecret) + `"
    grant_types: [client_credentials, ` + te + `]
    scopes: [billing:read]
    resources: [` + billingURL + `]
    token_exchange: {from_clients: [gateway], resources: [` + billingURL + `]}
  - client_id: imp
    secret_hash: "` + config.HashSecret(impSecret) + `"
    grant_types: [` + te + `]
    token_exchange: {from_clients: [web, spa], resources: [` + billingURL + `, ` + resourceURL + `], impersonation: true}
`,
	}
}

func exchangeForm(subject, subjectType string, extra url.Values) url.Values {
	return merge(url.Values{"grant_type": {config.GrantTokenExchange}, "subject_token": {subject}, "subject_token_type": {subjectType}}, extra)
}

func TestTokenExchange(t *testing.T) {
	e := newEnv(t, exchangeYAML()...)
	b := e.browser()
	user := b.fullLogin(&authReq{clientID: "web", redirect: webRedirect, scope: "openid email mcp:tools", resource: resourceURL})
	userAT := user["access_token"].(string)
	uc := claims(t, userAT)
	actorTok := func(id, secret string) string {
		t.Helper()
		st, tok := e.token(url.Values{"grant_type": {"client_credentials"}}, id, secret)
		if st != 200 {
			t.Fatalf("client credentials for %s: %d %v", id, st, tok)
		}
		return tok["access_token"].(string)
	}
	gwActor := actorTok("gateway", gatewaySecret)

	// Delegation: the gateway acts for the user at billing.
	form := exchangeForm(userAT, tokenTypeAccess, url.Values{"actor_token": {gwActor}, "actor_token_type": {tokenTypeAccess}, "resource": {billingURL}})
	st, tok := e.token(form, "gateway", gatewaySecret)
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	if tok["issued_token_type"] != tokenTypeAccess || tok["token_type"] != "Bearer" || tok["refresh_token"] != nil || tok["id_token"] != nil {
		t.Errorf("response: %v", tok)
	}
	if tok["scope"] != "billing:read email" {
		t.Errorf("scope: %v", tok["scope"])
	}
	xAT := tok["access_token"].(string)
	xc := claims(t, xAT)
	act, _ := xc["act"].(map[string]any)
	if xc["sub"] != uc["sub"] || xc["aud"] != billingURL || xc["client_id"] != "gateway" || xc["grant_id"] != uc["grant_id"] ||
		act["sub"] != "gateway" || act["act"] != nil || xc["email"] != "alice@example.com" || xc["exp"].(float64) > uc["exp"].(float64) {
		t.Errorf("claims: %v", xc)
	}
	// The resource sees it, with its actor.
	st, out := e.post("/introspect", url.Values{"token": {xAT}}, "billing-api", billingSecret, nil)
	if st != 200 || out["active"] != true || out["act"] == nil || out["client_id"] != "gateway" {
		t.Errorf("introspect: %d %v", st, out)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "token_exchanged", 5); len(evs) != 1 || evs[0].Detail["actor"] != "gateway" || evs[0].Detail["from_client"] != "web" {
		t.Errorf("audit: %v", evs)
	}

	// Delegation of delegation keeps the chain: chain acts for the user, after the gateway.
	st, tok = e.token(exchangeForm(xAT, tokenTypeAccess, url.Values{"actor_token": {actorTok("chain", chainSecret)}, "actor_token_type": {tokenTypeAccess}}), "chain", chainSecret)
	if st != 200 {
		t.Fatalf("chained exchange: %d %v", st, tok)
	}
	cc := claims(t, tok["access_token"].(string))
	act, _ = cc["act"].(map[string]any)
	inner, _ := act["act"].(map[string]any)
	if act["sub"] != "chain" || inner["sub"] != "gateway" || cc["sub"] != uc["sub"] || cc["scope"] != "billing:read email" {
		t.Errorf("chained claims: %v", cc)
	}
	// chain may exchange the gateway's tokens, not web's.
	if st, out := e.token(exchangeForm(userAT, tokenTypeAccess, url.Values{"actor_token": {actorTok("chain", chainSecret)}, "actor_token_type": {tokenTypeAccess}}), "chain", chainSecret); st != 400 || out["error"] != "invalid_request" {
		t.Errorf("chain exchanging web's token: %d %v", st, out)
	}

	// Impersonation, where allowed: no act.
	st, tok = e.token(exchangeForm(userAT, tokenTypeAccess, url.Values{"audience": {billingURL}}), "imp", impSecret)
	if st != 200 || claims(t, tok["access_token"].(string))["act"] != nil {
		t.Errorf("impersonation: %d %v", st, tok)
	}
	// An ID token as the subject.
	st, tok = e.token(exchangeForm(user["id_token"].(string), tokenTypeID, url.Values{"resource": {billingURL}}), "imp", impSecret)
	if st != 200 || claims(t, tok["access_token"].(string))["grant_id"] != uc["grant_id"] {
		t.Errorf("id token subject: %d %v", st, tok)
	}

	spa := e.browser().fullLogin(&authReq{clientID: "spa", redirect: "https://spa.example.com/cb", scope: "mcp:tools", resource: resourceURL})
	withActor := url.Values{"actor_token": {gwActor}, "actor_token_type": {tokenTypeAccess}}
	for name, tc := range map[string]struct {
		form       url.Values
		user, pass string
		err        string
	}{
		"no actor, no impersonation": {exchangeForm(userAT, tokenTypeAccess, nil), "gateway", gatewaySecret, "invalid_request"},
		"from a client not listed":   {exchangeForm(spa["access_token"].(string), tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
		"a client's own token":       {exchangeForm(gwActor, tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
		"garbage":                    {exchangeForm("garbage", tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
		"refresh token as subject":   {exchangeForm(user["refresh_token"].(string), tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
		"wrong subject type":         {exchangeForm(userAT, tokenTypeID, withActor), "gateway", gatewaySecret, "invalid_request"},
		"unknown subject type":       {exchangeForm(userAT, "urn:ietf:params:oauth:token-type:saml2", withActor), "gateway", gatewaySecret, "invalid_request"},
		"no subject":                 {url.Values{"grant_type": {config.GrantTokenExchange}}, "gateway", gatewaySecret, "invalid_request"},
		"resource not in policy":     {exchangeForm(userAT, tokenTypeAccess, merge(withActor, url.Values{"resource": {resourceURL}})), "gateway", gatewaySecret, "invalid_target"},
		"resource and audience":      {exchangeForm(userAT, tokenTypeAccess, url.Values{"resource": {billingURL}, "audience": {resourceURL}}), "imp", impSecret, "invalid_target"},
		"no resource, several":       {exchangeForm(userAT, tokenTypeAccess, nil), "imp", impSecret, "invalid_target"},
		"scope beyond":               {exchangeForm(userAT, tokenTypeAccess, merge(withActor, url.Values{"scope": {"billing:write"}})), "gateway", gatewaySecret, "invalid_scope"},
		"refresh token requested":    {exchangeForm(userAT, tokenTypeAccess, merge(withActor, url.Values{"requested_token_type": {"urn:ietf:params:oauth:token-type:refresh_token"}})), "gateway", gatewaySecret, "invalid_request"},
		"another client's actor":     {exchangeForm(userAT, tokenTypeAccess, url.Values{"actor_token": {actorTok("chain", chainSecret)}, "actor_token_type": {tokenTypeAccess}}), "gateway", gatewaySecret, "invalid_request"},
		"actor type without token":   {exchangeForm(userAT, tokenTypeAccess, url.Values{"actor_token_type": {tokenTypeAccess}}), "imp", impSecret, "invalid_request"},
		"client without the grant":   {exchangeForm(userAT, tokenTypeAccess, nil), "web", e.webCSec, "unauthorized_client"},
	} {
		if st, out := e.token(tc.form, tc.user, tc.pass); st != 400 || out["error"] != tc.err {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	if st, out := e.token(exchangeForm(userAT, tokenTypeAccess, url.Values{"client_id": {"spa"}}), "", ""); st != 400 || out["error"] != "unauthorized_client" {
		t.Errorf("public client: %d %v", st, out)
	}

	// Revoking the exchanged token ends it, not the user's grant with web.
	if st, _ := e.post("/revoke", url.Values{"token": {xAT}}, "gateway", gatewaySecret, nil); st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	if _, out := e.post("/introspect", url.Values{"token": {xAT}}, "billing-api", billingSecret, nil); out["active"] != false {
		t.Errorf("revoked exchanged token is active: %v", out)
	}
	if _, out := e.post("/introspect", url.Values{"token": {userAT}}, "web", e.webCSec, nil); out["active"] != true {
		t.Errorf("revoking the exchanged token ended the user's: %v", out)
	}
	// Revoking the user's grant ends every token exchanged from it.
	st, tok = e.token(form, "gateway", gatewaySecret)
	if st != 200 {
		t.Fatalf("exchange again: %d %v", st, tok)
	}
	e.store.RevokeGrant(e.ctx(), uc["grant_id"].(string), "", "test")
	if _, out := e.post("/introspect", url.Values{"token": {tok["access_token"].(string)}}, "billing-api", billingSecret, nil); out["active"] != false {
		t.Errorf("token from a revoked grant is active: %v", out)
	}
	if st, out := e.token(form, "gateway", gatewaySecret); st != 400 || out["error"] != "invalid_request" {
		t.Errorf("exchanging a revoked grant's token: %d %v", st, out)
	}
}

func TestTokenExchangeUserPolicy(t *testing.T) {
	// The target resource's access rule applies to the user.
	e := newEnv(t, exchangeYAML()...)
	e.idp.setUser(fakeUser{Sub: "carol", Email: "carol@elsewhere.org", Name: "Carol", Verified: true})
	user := e.browser().fullLogin(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	if st, out := e.token(exchangeForm(user["access_token"].(string), tokenTypeAccess, url.Values{"resource": {resourceURL}}), "imp", impSecret); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("user the resource refuses: %d %v", st, out)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "token_exchange_denied", 5); len(evs) != 1 {
		t.Errorf("audit: %v", evs)
	}
}
