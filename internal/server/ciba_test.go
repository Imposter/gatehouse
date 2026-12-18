package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// OpenID Connect CIBA Core 1.0, poll and ping modes.

const bankSecret = "bank-secret-value"

func cibaYAML(k *clientKey, t *testing.T) []string {
	ciba := `"` + config.GrantCIBA + `"`
	sec := `"` + config.HashSecret(bankSecret) + `"`
	return []string{"smtp: {host: mail.test, from: g@example.com}\n", "clients+:\n" + `  - client_id: bank
    name: Bank
    secret_hash: ` + sec + `
    grant_types: [` + ciba + `, refresh_token]
    access: {any_user: true}
  - client_id: pinger
    name: Pinger
    secret_hash: ` + sec + `
    grant_types: [` + ciba + `]
    resources: [` + resourceURL + `]
    access: {domains: [example.com]}
    backchannel_token_delivery_mode: ping
    backchannel_client_notification_endpoint: {hooks}/ping
  - client_id: strict
    name: Strict
    secret_hash: ` + sec + `
    grant_types: [` + ciba + `]
    access: {any_user: true}
    ciba_require_mfa: true
  - client_id: fresh
    name: Fresh
    secret_hash: ` + sec + `
    grant_types: [` + ciba + `]
    access: {any_user: true}
    ciba_require_recent_login: true
  - client_id: bobonly
    name: Bob's App
    secret_hash: ` + sec + `
    grant_types: [` + ciba + `]
    access: {emails: [bob@example.com]}
  - client_id: signed
    name: Signed
    jwks: ` + k.jwks(t) + `
    grant_types: [` + ciba + `]
    access: {any_user: true}
    require_signed_request_object: true
`}
}

// cibaAnswer is what a test reads from /bc-authorize or the token endpoint.
type cibaAnswer struct {
	AuthReqID    string `json:"auth_req_id"`
	ExpiresIn    int64  `json:"expires_in"`
	Interval     int64  `json:"interval"`
	Error        string `json:"error"`
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
}

// postTyped posts a form and decodes the answer into out.
func (e *env) postTyped(path string, form url.Values, user, pass string, out any) int {
	e.t.Helper()
	st, r := e.postForm(path, form, user, pass, nil)
	r.into(out)
	return st
}

func (e *env) bcAuthorize(clientID string, form url.Values) (int, cibaAnswer) {
	e.t.Helper()
	var out cibaAnswer
	st := e.postTyped("/bc-authorize", form, clientID, bankSecret, &out)
	return st, out
}

func (e *env) cibaToken(clientID, authReqID string) (int, cibaAnswer) {
	e.t.Helper()
	var out cibaAnswer
	st := e.postTyped("/token", url.Values{"grant_type": {config.GrantCIBA}, "auth_req_id": {authReqID}}, clientID, bankSecret, &out)
	return st, out
}

// cibaPollReady lets the next poll through at once.
func (e *env) cibaPollReady() {
	e.t.Helper()
	if err := e.store.DB().Exec(`UPDATE ciba_requests SET last_polled_at = 0`).Error; err != nil {
		e.t.Fatal(err)
	}
}

// cibaList loads the sign-in requests on the account page.
func (b *browser) cibaList() apiCIBAList {
	b.e.t.Helper()
	st, out := b.call("GET", "/api/v1/account/ciba", "", nil)
	if st != 200 {
		b.e.t.Fatalf("sign-in requests: %d %v", st, out)
	}
	return as[apiCIBAList](out)
}

// cibaDecide approves or denies a sign-in request, returning the status and error code.
func (b *browser) cibaDecide(id, decision string) (int, string) {
	b.e.t.Helper()
	st, out := b.call("POST", "/api/v1/account/ciba/"+id, accountCSRF(b.e.t, b), apiDecision{Decision: decision})
	return st, out.Error
}

func TestCIBAPollFlow(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "ciba-1")
	e := newEnv(t, cibaYAML(k, t)...)
	b := e.browser()
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"}) // Alice exists, signed in

	st, a := e.bcAuthorize("bank", url.Values{"scope": {"openid email"}, "login_hint": {"Alice@Example.com"}, "binding_message": {"W4SCT"}})
	if st != 200 || len(a.AuthReqID) < 40 || a.ExpiresIn != 300 || a.Interval != 5 {
		t.Fatalf("bc-authorize: %d %+v", st, a)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM ciba_requests WHERE id_hash = ?`, store.Hash(a.AuthReqID)); n != 1 {
		t.Errorf("auth_req_id not stored hashed")
	}
	// The user is emailed a link to the account page.
	m := e.mail.waitFor(t, "alice@example.com", "Sign-in request from Bank")
	if !strings.Contains(m.Body, "W4SCT") || !strings.Contains(m.Body, e.issuer+"/account#sign-in-requests") {
		t.Errorf("email: %s", m.Body)
	}

	// Polling: pending, then too fast; another client can't use it.
	if st, out := e.cibaToken("bank", a.AuthReqID); st != 400 || out.Error != "authorization_pending" {
		t.Errorf("first poll: %d %+v", st, out)
	}
	if st, out := e.cibaToken("bank", a.AuthReqID); st != 400 || out.Error != "slow_down" {
		t.Errorf("fast poll: %d %+v", st, out)
	}
	e.cibaPollReady()
	if st, out := e.cibaToken("strict", a.AuthReqID); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("another client: %d %+v", st, out)
	}
	if st, out := e.requestToken(url.Values{"grant_type": {config.GrantCIBA}, "auth_req_id": {a.AuthReqID}}, "web", e.webCSec); st != 400 || out.Error != "unauthorized_client" {
		t.Errorf("a client without the grant: %d %v", st, out)
	}

	// The account page lists the request; approving needs the CSRF token.
	list := b.cibaList()
	if len(list.Requests) != 1 || list.Requests[0].BindingMessage != "W4SCT" || list.Requests[0].Client.Name != "Bank" || list.Requests[0].Needs != "" {
		t.Fatalf("list %+v", list)
	}
	id := list.Requests[0].ID
	if st, _ := b.call("POST", "/api/v1/account/ciba/"+id, "", apiDecision{Decision: "allow"}); st != 403 {
		t.Errorf("without CSRF: %d", st)
	}
	if st, _ := e.browser().call("POST", "/api/v1/account/ciba/"+id, "x", apiDecision{Decision: "allow"}); st != 401 {
		t.Errorf("another browser (signed out): %d", st)
	}
	if st, code := b.cibaDecide(id, "allow"); st != 204 {
		t.Fatalf("approve: %d %s", st, code)
	}
	if st, _ := b.cibaDecide(id, "deny"); st != 404 {
		t.Errorf("deciding twice: %d", st)
	}
	if len(b.cibaList().Requests) != 0 {
		t.Error("a decided request is still listed")
	}

	// The tokens: an ID token without a nonce or sid, and a refresh token.
	e.cibaPollReady()
	st, tok := e.cibaToken("bank", a.AuthReqID)
	if st != 200 || tok.AccessToken == "" || tok.IDToken == "" || tok.RefreshToken == "" || tok.TokenType != "Bearer" {
		t.Fatalf("token: %d %+v", st, tok)
	}
	idc := idtClaims(t, tok.IDToken)
	if idc.Audience != "bank" || idc.Email != "alice@example.com" || idc.Nonce != "" || idc.SessionID != "" || idc.AuthTime == 0 {
		t.Errorf("ID token %+v", idc)
	}
	if st, _ := e.refresh2("bank", tok.RefreshToken); st != 200 {
		t.Errorf("refresh: %d", st)
	}
	// Used once: a replay revokes the grant.
	e.cibaPollReady()
	if st, out := e.cibaToken("bank", a.AuthReqID); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("replay: %d %+v", st, out)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM grants WHERE revoked_reason = 'auth_req_id_reuse'`); n != 1 {
		t.Errorf("grant not revoked after the replay: %d", n)
	}
	for _, ev := range []string{"ciba_requested", "ciba_approved", "ciba_reuse_detected"} {
		if n := countRows(t, e, `SELECT COUNT(*) FROM audit WHERE event = ?`, ev); n != 1 {
			t.Errorf("audit %s: %d", ev, n)
		}
	}

	// Denied: access_denied.
	_, a = e.bcAuthorize("bank", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}})
	list = b.cibaList()
	if st, _ := b.cibaDecide(list.Requests[0].ID, "deny"); st != 204 {
		t.Fatal(st)
	}
	if st, out := e.cibaToken("bank", a.AuthReqID); st != 400 || out.Error != "access_denied" {
		t.Errorf("denied: %d %+v", st, out)
	}

	// Expired: expired_token.
	_, a = e.bcAuthorize("bank", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}, "requested_expiry": {"30"}})
	if a.ExpiresIn != 30 {
		t.Errorf("requested_expiry: %d", a.ExpiresIn)
	}
	e.store.DB().Exec(`UPDATE ciba_requests SET expires_at = ? WHERE id_hash = ?`, time.Now().Unix()-1, store.Hash(a.AuthReqID))
	if st, out := e.cibaToken("bank", a.AuthReqID); st != 400 || out.Error != "expired_token" {
		t.Errorf("expired: %d %+v", st, out)
	}
}

// refresh2 refreshes a confidential CIBA client's token.
func (e *env) refresh2(clientID, rt string) (int, cibaAnswer) {
	var out cibaAnswer
	st := e.postTyped("/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, clientID, bankSecret, &out)
	return st, out
}

// A hint that names nobody gets an auth_req_id all the same, which only ever expires: the
// client can't tell which addresses have accounts. Nobody is asked or emailed.
func TestCIBAUnknownUserIsPrivate(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "ciba-1")
	e := newEnv(t, cibaYAML(k, t)...)
	b := e.browser()
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	known, ka := e.bcAuthorize("bank", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}})
	e.mail.waitFor(t, "alice@example.com", "Sign-in request")
	sent := e.mail.count()
	for _, hint := range []string{"nobody@example.com", "alice-sub", ""} {
		form := url.Values{"scope": {"openid"}, "login_hint": {hint}}
		st, a := e.bcAuthorize("bank", form)
		if hint == "" {
			if st != 400 || a.Error != "invalid_request" {
				t.Errorf("no hint: %d %+v", st, a)
			}
			continue
		}
		if st != known || a.AuthReqID == "" || a.ExpiresIn != ka.ExpiresIn || a.Interval != ka.Interval {
			t.Errorf("%q: %d %+v (known: %d %+v)", hint, st, a, known, ka)
		}
		if st, out := e.cibaToken("bank", a.AuthReqID); st != 400 || out.Error != "authorization_pending" {
			t.Errorf("%q poll: %d %+v", hint, st, out)
		}
	}
	// A user the client's policy doesn't allow: the same.
	if st, a := e.bcAuthorize("bobonly", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}}); st != 200 || a.AuthReqID == "" {
		t.Errorf("not allowed: %d %+v", st, a)
	}
	if n := len(b.cibaList().Requests); n != 1 {
		t.Errorf("requests shown to Alice: %d", n)
	}
	time.Sleep(20 * time.Millisecond)
	if e.mail.count() != sent {
		t.Error("an unanswerable request sent mail")
	}
	// Too many pending requests for one user: the extra ones are answered alike, unasked.
	for range cibaMaxPending + 2 {
		if st, _ := e.bcAuthorize("bank", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}}); st != 200 {
			t.Fatal(st)
		}
	}
	if n := len(b.cibaList().Requests); n != cibaMaxPending {
		t.Errorf("pending requests shown: %d", n)
	}
}

func TestCIBARequestValidation(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "ciba-1")
	e := newEnv(t, cibaYAML(k, t)...)
	e.browser().loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	hint := url.Values{"login_hint": {"alice@example.com"}}
	for name, c := range map[string]struct {
		client string
		form   url.Values
		code   string
	}{
		"no openid":          {"bank", merge(hint, url.Values{"scope": {"email"}}), "invalid_scope"},
		"two hints":          {"bank", merge(hint, url.Values{"scope": {"openid"}, "id_token_hint": {"x.y.z"}}), "invalid_request"},
		"login_hint_token":   {"bank", url.Values{"scope": {"openid"}, "login_hint_token": {"x"}}, "invalid_request"},
		"bad id_token_hint":  {"bank", url.Values{"scope": {"openid"}, "id_token_hint": {"x.y.z"}}, "invalid_request"},
		"long binding":       {"bank", merge(hint, url.Values{"scope": {"openid"}, "binding_message": {strings.Repeat("x", 65)}}), "invalid_binding_message"},
		"control in binding": {"bank", merge(hint, url.Values{"scope": {"openid"}, "binding_message": {"a\nb"}}), "invalid_binding_message"},
		"bad expiry":         {"bank", merge(hint, url.Values{"scope": {"openid"}, "requested_expiry": {"-5"}}), "invalid_request"},
		"unknown resource":   {"bank", merge(hint, url.Values{"scope": {"openid"}, "resource": {"https://nope.example.com"}}), "invalid_target"},
		"ping without token": {"pinger", merge(hint, url.Values{"scope": {"openid"}}), "invalid_request"},
		"web (no CIBA)":      {"web", merge(hint, url.Values{"scope": {"openid"}}), "unauthorized_client"},
	} {
		user, pass := c.client, bankSecret
		if c.client == "web" {
			pass = e.webCSec
		}
		var out cibaAnswer
		if st := e.postTyped("/bc-authorize", c.form, user, pass, &out); st != 400 || out.Error != c.code {
			t.Errorf("%s: %d %+v, want %s", name, st, out, c.code)
		}
	}
	var out cibaAnswer
	if st := e.postTyped("/bc-authorize", merge(hint, url.Values{"scope": {"openid"}}), "bank", "wrong", &out); st != 401 || out.Error != "invalid_client" {
		t.Errorf("wrong secret: %d %+v", st, out)
	}
	// A signed-request client must sign.
	assert := assertionForm(k.assertion(t, "signed", e.issuer+"/bc-authorize", nil))
	if st := e.postTyped("/bc-authorize", merge(merge(hint, assert), url.Values{"scope": {"openid"}, "client_id": {"signed"}}), "", "", &out); st != 400 || out.Error != "invalid_request" {
		t.Errorf("unsigned request of a signed-request client: %d %+v", st, out)
	}
}

// cibaRequest signs an authentication request for the signed client.
func (k *clientKey) cibaRequest(t *testing.T, e *env, change func(*cibaRequestClaims)) string {
	t.Helper()
	now := time.Now()
	c := cibaRequestClaims{
		Claims: jwt.Claims{Issuer: "signed", Audience: jwt.Audience{e.issuer}, Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			NotBefore: jwt.NewNumericDate(now), IssuedAt: jwt.NewNumericDate(now), ID: store.NewID()},
		Scope: "openid", LoginHint: "alice@example.com", BindingMessage: "SIGNED",
	}
	if change != nil {
		change(&c)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", k.kid))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestCIBASignedRequest(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "ciba-1")
	e := newEnv(t, cibaYAML(k, t)...)
	b := e.browser()
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	send := func(req string, extra url.Values) (int, cibaAnswer) {
		form := merge(assertionForm(k.assertion(t, "signed", e.issuer+"/bc-authorize", nil)), url.Values{"client_id": {"signed"}, "request": {req}})
		var out cibaAnswer
		st := e.postTyped("/bc-authorize", merge(form, extra), "", "", &out)
		return st, out
	}
	req := k.cibaRequest(t, e, nil)
	if st, a := send(req, nil); st != 200 || a.AuthReqID == "" {
		t.Fatalf("signed request: %d %+v", st, a)
	}
	if l := b.cibaList(); len(l.Requests) != 1 || l.Requests[0].BindingMessage != "SIGNED" {
		t.Errorf("list %+v", l)
	}
	if st, a := send(req, nil); st != 400 || a.Error != "invalid_request" {
		t.Errorf("replayed jti: %d %+v", st, a)
	}
	for name, change := range map[string]func(*cibaRequestClaims){
		"no nbf":     func(c *cibaRequestClaims) { c.NotBefore = nil },
		"no jti":     func(c *cibaRequestClaims) { c.ID = "" },
		"wrong aud":  func(c *cibaRequestClaims) { c.Audience = jwt.Audience{"https://other.example.com"} },
		"wrong iss":  func(c *cibaRequestClaims) { c.Issuer = "bank" },
		"expired":    func(c *cibaRequestClaims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Hour)) },
		"long-lived": func(c *cibaRequestClaims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(time.Hour)) },
	} {
		if st, a := send(k.cibaRequest(t, e, change), nil); st != 400 || a.Error != "invalid_request" {
			t.Errorf("%s: %d %+v", name, st, a)
		}
	}
	// Parameters must be inside the signed request.
	if st, a := send(k.cibaRequest(t, e, nil), url.Values{"binding_message": {"OUTSIDE"}}); st != 400 || a.Error != "invalid_request" {
		t.Errorf("parameter outside: %d %+v", st, a)
	}
	// Signed by another key.
	other := newClientKey(t, "ciba-1")
	if st, a := send(other.cibaRequest(t, e, nil), nil); st != 400 || a.Error != "invalid_request" {
		t.Errorf("another key: %d %+v", st, a)
	}
}

func TestCIBAIDTokenHint(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "ciba-1")
	e := newEnv(t, cibaYAML(k, t)...)
	b := e.browser()
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	st, a := e.bcAuthorize("bank", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}})
	if st != 200 {
		t.Fatal(st)
	}
	b.cibaDecide(b.cibaList().Requests[0].ID, "allow")
	_, tok := e.cibaToken("bank", a.AuthReqID)
	if tok.IDToken == "" {
		t.Fatalf("no ID token: %+v", tok)
	}
	// The client names the user again by the ID token it got.
	if st, a := e.bcAuthorize("bank", url.Values{"scope": {"openid"}, "id_token_hint": {tok.IDToken}}); st != 200 || a.AuthReqID == "" {
		t.Fatalf("id_token_hint: %d %+v", st, a)
	}
	if n := len(b.cibaList().Requests); n != 1 {
		t.Errorf("requests: %d", n)
	}
	// Another client's ID token is no hint for this one.
	if st, a := e.bcAuthorize("strict", url.Values{"scope": {"openid"}, "id_token_hint": {tok.IDToken}}); st != 400 || a.Error != "invalid_request" {
		t.Errorf("another client's ID token: %d %+v", st, a)
	}
}

func TestCIBAPingMode(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "ciba-1")
	e := newEnv(t, cibaYAML(k, t)...)
	b := e.browser()
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	st, a := e.bcAuthorize("pinger", url.Values{"scope": {"openid mcp:tools"}, "resource": {resourceURL}, "login_hint": {"alice@example.com"}, "client_notification_token": {"notify-me-8b3f"}})
	if st != 200 {
		t.Fatalf("bc-authorize: %d %+v", st, a)
	}
	// The client may poll in ping mode too.
	if st, out := e.cibaToken("pinger", a.AuthReqID); st != 400 || out.Error != "authorization_pending" {
		t.Errorf("poll: %d %+v", st, out)
	}
	if st, _ := b.cibaDecide(b.cibaList().Requests[0].ID, "allow"); st != 204 {
		t.Fatal(st)
	}
	// The ping: the auth_req_id, with the notification token as a bearer token.
	e.hooks.answer(http.StatusServiceUnavailable) // down at first: retried
	e.gh.deliverRound(e.ctx())
	e.store.DB().Exec(`UPDATE backchannel_outbox SET next_at = 0`)
	e.gh.waitDeliveries(5 * time.Second)
	calls := e.hooks.take()
	if len(calls) != 2 {
		t.Fatalf("pings: %d", len(calls))
	}
	var ping struct {
		AuthReqID string `json:"auth_req_id"`
	}
	if err := json.Unmarshal(calls[1].Body, &ping); err != nil || ping.AuthReqID != a.AuthReqID || calls[1].Auth != "Bearer notify-me-8b3f" ||
		calls[1].ContentType != "application/json" || calls[1].URL != e.hooks.srv.URL+"/ping" {
		t.Errorf("ping %+v %s", calls[1], calls[1].Body)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM backchannel_outbox WHERE body LIKE ?`, "%"+a.AuthReqID+"%"); n != 0 {
		t.Error("the auth_req_id is queued in the clear")
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM audit WHERE event = 'ciba_ping_delivered'`); n != 1 {
		t.Errorf("ping audit events: %d", n)
	}
	// With a DPoP proof, the tokens are bound to its key.
	e.cibaPollReady()
	dk := newDPoPKey(t)
	st, tok, _ := e.call("POST", "/token", url.Values{"grant_type": {config.GrantCIBA}, "auth_req_id": {a.AuthReqID}, "resource": {resourceURL}},
		"pinger", bankSecret, dpopHdr(dk.proof(t, "POST", e.issuer+"/token", nil)))
	if st != 200 || tok.AccessToken == "" || tok.TokenType != "DPoP" {
		t.Fatalf("token: %d %+v", st, tok)
	}
	if c := atClaims(t, tok.AccessToken); c.Audience != resourceURL || c.Scope != "openid mcp:tools" || cnfOf(t, tok.AccessToken).Cnf.JKT != dk.jkt(t) {
		t.Errorf("access token %+v", c)
	}
	// A deny is pinged too.
	_, a = e.bcAuthorize("pinger", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}, "client_notification_token": {"n2"}})
	b.cibaDecide(b.cibaList().Requests[0].ID, "deny")
	e.gh.waitDeliveries(5 * time.Second)
	if calls := e.hooks.take(); len(calls) != 1 || calls[0].Auth != "Bearer n2" {
		t.Errorf("deny pings: %+v", calls)
	}
}

func TestCIBAApprovalNeeds(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "ciba-1")
	e := newEnv(t, cibaYAML(k, t)...)
	b := e.browser()
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"}) // a provider sign-in: no second factor
	e.bcAuthorize("strict", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}})
	list := b.cibaList()
	if len(list.Requests) != 1 || list.Requests[0].Needs != "mfa" {
		t.Fatalf("list %+v", list)
	}
	if st, code := b.cibaDecide(list.Requests[0].ID, "allow"); st != 401 || code != "mfa_required" {
		t.Errorf("approve without MFA: %d %s", st, code)
	}
	// Denying needs nothing more.
	if st, _ := b.cibaDecide(list.Requests[0].ID, "deny"); st != 204 {
		t.Errorf("deny: %d", st)
	}
	// A recent sign-in: fine now, refused once the sign-in is old.
	e.bcAuthorize("fresh", url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}})
	list = b.cibaList()
	if list.Requests[0].Needs != "" {
		t.Errorf("needs %q right after signing in", list.Requests[0].Needs)
	}
	e.store.DB().Exec(`UPDATE sessions SET auth_time = ?`, time.Now().Add(-24*time.Hour).Unix())
	if st, code := b.cibaDecide(list.Requests[0].ID, "allow"); st != 401 || code != "reauth_required" {
		t.Errorf("approve with an old sign-in: %d %s", st, code)
	}
	// A request is the user's own: another user can't decide it.
	if n := countRows(t, e, `SELECT COUNT(*) FROM ciba_requests WHERE status = 'pending' AND user_id <> ''`); n != 1 {
		t.Fatalf("pending: %d", n)
	}
	other := e.browser()
	e.idp.setUser(fakeUser{Sub: "bob-sub", Email: "bob@example.com", Name: "Bob", Verified: true})
	other.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	if st, _ := other.cibaDecide(list.Requests[0].ID, "allow"); st != 404 {
		t.Errorf("another user's decision: %d", st)
	}
}

func TestCIBAConfig(t *testing.T) {
	base := "issuer: https://id.example.com\nupstreams: [{id: g, issuer: https://accounts.google.com, client_id: x, client_secret: y}]\nclients:\n  - client_id: a\n    access: {any_user: true}\n"
	sec := "    secret_hash: \"" + config.HashSecret("s") + "\"\n"
	ciba := "    grant_types: [\"" + config.GrantCIBA + "\"]\n"
	for name, extra := range map[string]string{
		"public":           ciba,
		"push":             sec + ciba + "    backchannel_token_delivery_mode: push\n",
		"ping, no URL":     sec + ciba + "    backchannel_token_delivery_mode: ping\n",
		"ping, http":       sec + ciba + "    backchannel_token_delivery_mode: ping\n    backchannel_client_notification_endpoint: http://a.example.com/ping\n",
		"poll with URL":    sec + ciba + "    backchannel_client_notification_endpoint: https://a.example.com/ping\n",
		"mfa without CIBA": sec + "    redirect_uris: [https://a.example.com/cb]\n    ciba_require_mfa: true\n",
	} {
		if _, err := config.Parse([]byte(base+extra), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := config.Parse([]byte(base+sec+"    grant_types: [\""+config.GrantCIBA+"\", refresh_token]\n"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Client("a").BackchannelTokenDeliveryMode != "poll" || cfg.Tokens.CIBARequestTTL.D() != 5*time.Minute {
		t.Errorf("defaults: %q %v", cfg.Client("a").BackchannelTokenDeliveryMode, cfg.Tokens.CIBARequestTTL.D())
	}
}
