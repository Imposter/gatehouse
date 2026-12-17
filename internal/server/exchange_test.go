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
	user := b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid email mcp:tools", resource: resourceURL})
	userAT := user.AccessToken
	uc := atClaims(t, userAT)
	actorTok := func(id, secret string) string {
		t.Helper()
		st, tok := e.requestToken(url.Values{"grant_type": {"client_credentials"}}, id, secret)
		if st != 200 {
			t.Fatalf("client credentials for %s: %d %v", id, st, tok)
		}
		return tok.AccessToken
	}
	gwActor := actorTok("gateway", gatewaySecret)

	// Delegation: the gateway acts for the user at billing.
	form := exchangeForm(userAT, tokenTypeAccess, url.Values{"actor_token": {gwActor}, "actor_token_type": {tokenTypeAccess}, "resource": {billingURL}})
	st, tok := e.requestToken(form, "gateway", gatewaySecret)
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	if tok.IssuedTokenType != tokenTypeAccess || tok.TokenType != "Bearer" || tok.RefreshToken != "" || tok.IDToken != "" {
		t.Errorf("response: %+v", tok)
	}
	if tok.Scope != "billing:read email" {
		t.Errorf("scope: %v", tok.Scope)
	}
	xAT := tok.AccessToken
	xc := atClaims(t, xAT)
	if xc.Subject != uc.Subject || xc.Audience != billingURL || xc.ClientID != "gateway" || xc.GrantID != uc.GrantID ||
		xc.Act == nil || xc.Act.Subject != "gateway" || xc.Act.Act != nil || xc.Email != "alice@example.com" || xc.Expiry > uc.Expiry {
		t.Errorf("claims: %+v", xc)
	}
	// The resource sees it, with its actor.
	st, in := e.introspect(xAT, "billing-api", billingSecret)
	if st != 200 || !in.Active || in.Act == nil || in.ClientID != "gateway" {
		t.Errorf("introspect: %d %+v", st, in)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "token_exchanged", 5); len(evs) != 1 || evs[0].Detail["actor"] != "gateway" || evs[0].Detail["from_client"] != "web" {
		t.Errorf("audit: %v", evs)
	}

	// Delegation of delegation keeps the chain: chain acts for the user, after the gateway.
	st, tok = e.requestToken(exchangeForm(xAT, tokenTypeAccess, url.Values{"actor_token": {actorTok("chain", chainSecret)}, "actor_token_type": {tokenTypeAccess}}), "chain", chainSecret)
	if st != 200 {
		t.Fatalf("chained exchange: %d %v", st, tok)
	}
	cc := atClaims(t, tok.AccessToken)
	if cc.Act == nil || cc.Act.Subject != "chain" || cc.Act.Act == nil || cc.Act.Act.Subject != "gateway" || cc.Subject != uc.Subject || cc.Scope != "billing:read email" {
		t.Errorf("chained claims: %+v", cc)
	}
	// chain may exchange the gateway's tokens, not web's.
	if st, out := e.requestToken(exchangeForm(userAT, tokenTypeAccess, url.Values{"actor_token": {actorTok("chain", chainSecret)}, "actor_token_type": {tokenTypeAccess}}), "chain", chainSecret); st != 400 || out.Error != "invalid_request" {
		t.Errorf("chain exchanging web's token: %d %v", st, out)
	}

	// Impersonation, where allowed: no act.
	st, tok = e.requestToken(exchangeForm(userAT, tokenTypeAccess, url.Values{"audience": {billingURL}}), "imp", impSecret)
	if st != 200 || atClaims(t, tok.AccessToken).Act != nil {
		t.Errorf("impersonation: %d %v", st, tok)
	}
	// An ID token as the subject.
	st, tok = e.requestToken(exchangeForm(user.IDToken, tokenTypeID, url.Values{"resource": {billingURL}}), "imp", impSecret)
	if st != 200 || atClaims(t, tok.AccessToken).GrantID != uc.GrantID {
		t.Errorf("id token subject: %d %v", st, tok)
	}

	spa := e.browser().loginTokens(&authReq{clientID: "spa", redirect: "https://spa.example.com/cb", scope: "mcp:tools", resource: resourceURL})
	withActor := url.Values{"actor_token": {gwActor}, "actor_token_type": {tokenTypeAccess}}
	for name, tc := range map[string]struct {
		form       url.Values
		user, pass string
		err        string
	}{
		"no actor, no impersonation": {exchangeForm(userAT, tokenTypeAccess, nil), "gateway", gatewaySecret, "invalid_request"},
		"from a client not listed":   {exchangeForm(spa.AccessToken, tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
		"a client's own token":       {exchangeForm(gwActor, tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
		"garbage":                    {exchangeForm("garbage", tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
		"refresh token as subject":   {exchangeForm(user.RefreshToken, tokenTypeAccess, withActor), "gateway", gatewaySecret, "invalid_request"},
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
		if st, out := e.requestToken(tc.form, tc.user, tc.pass); st != 400 || out.Error != tc.err {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	if st, out := e.requestToken(exchangeForm(userAT, tokenTypeAccess, url.Values{"client_id": {"spa"}}), "", ""); st != 400 || out.Error != "unauthorized_client" {
		t.Errorf("public client: %d %v", st, out)
	}

	// Revoking the exchanged token ends it, not the user's grant with web.
	if st, _ := e.postForm("/revoke", url.Values{"token": {xAT}}, "gateway", gatewaySecret, nil); st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	if st, in := e.introspect(xAT, "billing-api", billingSecret); st != 200 || in.Active {
		t.Errorf("revoked exchanged token is active: %d %+v", st, in)
	}
	if _, in := e.introspect(userAT, "web", e.webCSec); !in.Active {
		t.Errorf("revoking the exchanged token ended the user's: %+v", in)
	}
	// Revoking the user's grant ends every token exchanged from it.
	st, tok = e.requestToken(form, "gateway", gatewaySecret)
	if st != 200 {
		t.Fatalf("exchange again: %d %v", st, tok)
	}
	e.store.RevokeGrant(e.ctx(), uc.GrantID, "", "test")
	if st, in := e.introspect(tok.AccessToken, "billing-api", billingSecret); st != 200 || in.Active {
		t.Errorf("token from a revoked grant is active: %d %+v", st, in)
	}
	if st, out := e.requestToken(form, "gateway", gatewaySecret); st != 400 || out.Error != "invalid_request" {
		t.Errorf("exchanging a revoked grant's token: %d %v", st, out)
	}
}

func TestTokenExchangeUserPolicy(t *testing.T) {
	// The target resource's access rule applies to the user.
	e := newEnv(t, exchangeYAML()...)
	e.idp.setUser(fakeUser{Sub: "carol", Email: "carol@elsewhere.org", Name: "Carol", Verified: true})
	user := e.browser().loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	if st, out := e.requestToken(exchangeForm(user.AccessToken, tokenTypeAccess, url.Values{"resource": {resourceURL}}), "imp", impSecret); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("user the resource refuses: %d %v", st, out)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "token_exchange_denied", 5); len(evs) != 1 {
		t.Errorf("audit: %v", evs)
	}
}
