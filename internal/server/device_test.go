package server

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/store"
)

// The device authorization grant (RFC 8628).

const tvSecret = "tv-secret-value"

func deviceYAML() string {
	dc := `"` + config.GrantDeviceCode + `"`
	return "clients+:\n" + `  - client_id: tv
    name: Living Room TV
    grant_types: [` + dc + `, refresh_token]
    access: {domains: [example.com]}
  - client_id: cli
    secret_hash: "` + config.HashSecret(tvSecret) + `"
    grant_types: [` + dc + `]
    resources: [` + resourceURL + `]
    access: {any_user: true}
  - client_id: fp-cli
    name: Company CLI
    grant_types: [` + dc + `]
    first_party: true
    access: {domains: [example.com]}
`
}

func deviceGrant(extra url.Values) url.Values {
	return merge(url.Values{"grant_type": {config.GrantDeviceCode}}, extra)
}

// startDevice asks for a device code as a public client.
func (e *env) startDevice(clientID string, extra url.Values) deviceAuthorization {
	e.t.Helper()
	st, out := e.postForm("/device_authorization", merge(url.Values{"client_id": {clientID}}, extra), "", "", nil)
	if st != 200 {
		e.t.Fatalf("device authorization: %d %v", st, out)
	}
	var d deviceAuthorization
	out.into(&d)
	return d
}

type userCodeBody struct {
	UserCode string `json:"user_code"`
}

type decisionBody struct {
	Decision string `json:"decision"`
}

// pollReady lets the next poll through at once (instead of waiting out the interval).
func (e *env) pollReady() {
	e.t.Helper()
	if err := e.store.DB().Exec(`UPDATE device_codes SET last_polled_at = 0`).Error; err != nil {
		e.t.Fatal(err)
	}
}

// approveDevice enters the user code in the browser, signs in if needed, and decides.
func (b *browser) approveDevice(userCode, decision string) interactionView {
	b.e.t.Helper()
	st, out := b.send("/api/v1/device", userCodeBody{userCode})
	if st != 200 {
		b.e.t.Fatalf("user code: %d %v", st, out)
	}
	u := b.follow(out.Redirect)
	if !strings.HasSuffix(u.Path, "/ui/device") || u.Query().Get("i") == "" {
		b.e.t.Fatalf("expected the device page, got %s", u)
	}
	id := u.Query().Get("i")
	st, ix := b.interaction(id)
	if st != 200 || ix.Stage != "device" {
		b.e.t.Fatalf("interaction: %d %+v", st, ix)
	}
	st, out = b.call("POST", "/api/v1/interactions/"+id+"/device", ix.CSRF, decisionBody{decision})
	if st != 200 {
		b.e.t.Fatalf("decision: %d %v", st, out)
	}
	return ix
}

func TestDeviceFlow(t *testing.T) {
	e := newEnv(t, deviceYAML())
	d := e.startDevice("tv", url.Values{"scope": {"openid email"}})
	userCode := d.UserCode
	if len(userCode) != 9 || userCode[4] != '-' || store.NormalizeUserCode(userCode) == "" || strings.Trim(userCode, store.UserCodeAlphabet+"-") != "" {
		t.Errorf("user code %q", userCode)
	}
	if d.VerificationURI != e.issuer+"/device" || d.VerificationURIComplete != e.issuer+"/device?user_code="+userCode ||
		d.Interval != 5 || d.ExpiresIn != 600 || d.DeviceCode == "" {
		t.Errorf("device authorization: %+v", d)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM device_codes WHERE device_hash = ?`, store.Hash(d.DeviceCode)); n != 1 {
		t.Errorf("device code not stored hashed: %d", n)
	}
	poll := url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}}

	// Polling: pending, then too fast.
	if st, out := e.requestToken(deviceGrant(poll), "", ""); st != 400 || out.Error != "authorization_pending" {
		t.Errorf("first poll: %d %v", st, out)
	}
	if st, out := e.requestToken(deviceGrant(poll), "", ""); st != 400 || out.Error != "slow_down" {
		t.Errorf("fast poll: %d %v", st, out)
	}
	if n := countRows(t, e, `SELECT interval_seconds FROM device_codes`); n != 10 {
		t.Errorf("interval after slow_down: %d", n)
	}
	// Another client can't redeem it.
	if st, out := e.requestToken(deviceGrant(merge(poll, url.Values{"client_id": {"spa"}})), "", ""); st != 400 || out.Error != "unauthorized_client" {
		t.Errorf("client without the grant: %d %v", st, out)
	}
	if st, out := e.requestToken(deviceGrant(url.Values{"device_code": {d.DeviceCode}}), "cli", tvSecret); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("another device client: %d %v", st, out)
	}

	// The verification URI opens the UI's page with the code filled in.
	b := e.browser()
	if res := b.get(d.VerificationURIComplete); res.StatusCode != 303 || res.Header.Get("Location") != e.issuer+"/ui/device?code="+userCode {
		t.Errorf("verification URI: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res := b.get(e.issuer + "/device?user_code=<script>"); res.Header.Get("Location") != e.issuer+"/ui/device" {
		t.Errorf("a bad code is reflected: %s", res.Header.Get("Location"))
	}
	// Typed in lower case, without the dash: the user signs in and approves.
	ix := b.approveDevice(strings.ToLower(strings.ReplaceAll(userCode, "-", "")), "allow")
	if ix.Client == nil || ix.Client.Name != "Living Room TV" || ix.Scopes == nil {
		t.Errorf("approval page: %+v", ix)
	}
	e.pollReady()
	st, tok := e.requestToken(deviceGrant(poll), "", "")
	if st != 200 || tok.RefreshToken == "" || tok.IDToken == "" || tok.Scope != "openid email" {
		t.Fatalf("token: %d %+v", st, tok)
	}
	at := atClaims(t, tok.AccessToken)
	idt := idtClaims(t, tok.IDToken)
	if at.ClientID != "tv" || at.Audience != "tv" || at.GrantID == "" || idt.Audience != "tv" || idt.Email != "alice@example.com" || idt.SessionID != "" {
		t.Errorf("claims: %+v %+v", at, idt)
	}
	if st, out := e.refreshTokens("tv", tok.RefreshToken, ""); st != 200 {
		t.Errorf("refresh: %d %v", st, out)
	}
	for _, ev := range []string{"device_code_issued", "device_approved", "grant_created"} {
		if evs, _ := e.store.AuditEvents(e.ctx(), ev, 5); len(evs) != 1 || evs[0].ClientID != "tv" {
			t.Errorf("audit %s: %v", ev, evs)
		}
	}
	// A device code works once; a replay revokes what it gave.
	e.pollReady()
	if st, out := e.requestToken(deviceGrant(poll), "", ""); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("replay: %d %v", st, out)
	}
	if g, _ := e.store.Grant(e.ctx(), at.GrantID); g == nil || g.RevokedAt == nil {
		t.Error("the replay didn't revoke the grant")
	}
	// The code can't be entered again.
	if st, out := b.send("/api/v1/device", userCodeBody{userCode}); st != 400 || out.Error != "invalid_code" {
		t.Errorf("used code entered again: %d %v", st, out)
	}

	// Denied: the device hears access_denied. The browser is signed in now, so no sign-in.
	d = e.startDevice("tv", nil)
	poll = url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}}
	st, out := b.send("/api/v1/device", userCodeBody{d.UserCode})
	if st != 200 || !strings.HasPrefix(out.Redirect, e.issuer+"/resume?") {
		t.Errorf("signed in already: %d %v", st, out)
	}
	b.approveDevice(d.UserCode, "deny")
	if st, out := e.requestToken(deviceGrant(poll), "", ""); st != 400 || out.Error != "access_denied" {
		t.Errorf("denied: %d %v", st, out)
	}

	// Expired.
	d = e.startDevice("tv", nil)
	execDB(t, e, `UPDATE device_codes SET expires_at = 1 WHERE device_hash = ?`, store.Hash(d.DeviceCode))
	if st, out := e.requestToken(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}}), "", ""); st != 400 || out.Error != "expired_token" {
		t.Errorf("expired: %d %v", st, out)
	}
	if st, out := b.send("/api/v1/device", userCodeBody{d.UserCode}); st != 400 || out.Error != "invalid_code" {
		t.Errorf("expired code entered: %d %v", st, out)
	}
	// Unknown device code.
	if st, out := e.requestToken(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {"nope"}}), "", ""); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("unknown: %d %v", st, out)
	}
}

// deviceEntry is the answer to an entered user code.
type deviceEntry struct {
	Redirect string `json:"redirect"`
	Client   struct {
		Name       string `json:"name"`
		FirstParty bool   `json:"first_party"`
	} `json:"client"`
}

func (b *browser) enterDeviceCode(userCode string) deviceEntry {
	b.e.t.Helper()
	st, out := b.send("/api/v1/device", userCodeBody{userCode})
	if st != 200 {
		b.e.t.Fatalf("user code: %d %v", st, out)
	}
	var d deviceEntry
	out.into(&d)
	return d
}

// A first-party client skips the approval page: entering the code and signing in approve.
func TestDeviceFirstParty(t *testing.T) {
	e := newEnv(t, deviceYAML())
	b := e.browser()
	d := e.startDevice("fp-cli", nil)
	entry := b.enterDeviceCode(d.UserCode)
	if entry.Client.Name != "Company CLI" || !entry.Client.FirstParty {
		t.Errorf("entry: %+v", entry)
	}
	// Not signed in: sign in, then straight to the success page.
	if u := b.follow(entry.Redirect); u.Path != "/ui/device" || u.Query().Get("done") != "approved" || u.Query().Get("i") != "" {
		t.Fatalf("after sign-in: %s", u)
	}
	poll := url.Values{"client_id": {"fp-cli"}, "device_code": {d.DeviceCode}}
	if st, tok := e.requestToken(deviceGrant(poll), "", ""); st != 200 || tok.AccessToken == "" {
		t.Fatalf("token: %d %v", st, tok)
	}
	evs, _ := e.store.AuditEvents(e.ctx(), "device_approved", 5)
	if len(evs) != 1 || evs[0].ClientID != "fp-cli" || evs[0].Detail["approval"] != "first_party" {
		t.Errorf("audit: %+v", evs)
	}

	// Signed in already: entering the code approves it.
	d = e.startDevice("fp-cli", nil)
	entry = b.enterDeviceCode(d.UserCode)
	if !strings.HasPrefix(entry.Redirect, e.issuer+"/resume?") {
		t.Fatalf("signed in: %s", entry.Redirect)
	}
	if u := b.follow(entry.Redirect); u.Query().Get("done") != "approved" {
		t.Fatalf("signed in: %s", u)
	}
	e.pollReady()
	if st, tok := e.requestToken(deviceGrant(url.Values{"client_id": {"fp-cli"}, "device_code": {d.DeviceCode}}), "", ""); st != 200 {
		t.Errorf("token: %d %v", st, tok)
	}

	// A third-party client still gets the approval page, for the same signed-in user.
	d = e.startDevice("tv", nil)
	entry = b.enterDeviceCode(d.UserCode)
	if entry.Client.FirstParty || entry.Client.Name != "Living Room TV" {
		t.Errorf("tv entry: %+v", entry)
	}
	if u := b.follow(entry.Redirect); u.Query().Get("i") == "" || u.Query().Get("done") != "" {
		t.Errorf("tv: %s", u)
	}
	b.approveDevice(d.UserCode, "allow")
	evs, _ = e.store.AuditEvents(e.ctx(), "device_approved", 5)
	if len(evs) != 3 || evs[0].ClientID != "tv" || evs[0].Detail["approval"] != "user" {
		t.Errorf("audit: %+v", evs)
	}

	// The access policy still applies: someone outside it is refused, and the device denied.
	e.idp.setUser(fakeUser{Sub: "carol", Email: "carol@elsewhere.org", Name: "Carol", Verified: true})
	d = e.startDevice("fp-cli", nil)
	cb := e.browser()
	if u := cb.follow(cb.enterDeviceCode(d.UserCode).Redirect); u.Path != "/ui/error" || u.Query().Get("code") != "access_denied" {
		t.Errorf("refused user: %s", u)
	}
	if st, out := e.requestToken(deviceGrant(url.Values{"client_id": {"fp-cli"}, "device_code": {d.DeviceCode}}), "", ""); st != 400 || out.Error != "access_denied" {
		t.Errorf("poll after a refused user: %d %v", st, out)
	}
}

func TestDeviceAuthorizationRequests(t *testing.T) {
	e := newEnv(t, deviceYAML())
	for name, tc := range map[string]struct {
		form       url.Values
		user, pass string
		status     int
		err        string
	}{
		"client without the grant": {url.Values{"client_id": {"spa"}}, "", "", 400, "unauthorized_client"},
		"web, authenticated":       {url.Values{}, "web", e.webCSec, 400, "unauthorized_client"},
		"unknown client":           {url.Values{"client_id": {"nobody"}}, "", "", 401, "invalid_client"},
		"confidential, no secret":  {url.Values{"client_id": {"cli"}}, "", "", 401, "invalid_client"},
		"unknown scope":            {url.Values{"client_id": {"tv"}, "scope": {"admin"}}, "", "", 400, "invalid_scope"},
		"resource not allowed":     {url.Values{"resource": {otherRes}}, "cli", tvSecret, 400, "invalid_target"},
		"unknown resource":         {url.Values{"client_id": {"tv"}, "resource": {"https://nope.example.com"}}, "", "", 400, "invalid_target"},
		"two resources":            {url.Values{"client_id": {"tv"}, "resource": {resourceURL, otherRes}}, "", "", 400, "invalid_target"},
	} {
		if st, out := e.postForm("/device_authorization", tc.form, tc.user, tc.pass, nil); st != tc.status || out.Error != tc.err {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	if res := e.browser().get(e.issuer + "/device_authorization"); res.StatusCode != 405 {
		t.Errorf("GET: %d", res.StatusCode)
	}

	// A confidential client with a resource: the default scopes are the resource's.
	st, res := e.postForm("/device_authorization", url.Values{"resource": {resourceURL}}, "cli", tvSecret, nil)
	if st != 200 {
		t.Fatalf("cli: %d %v", st, res)
	}
	var d deviceAuthorization
	res.into(&d)
	e.browser().approveDevice(d.UserCode, "allow")
	st, tok := e.requestToken(deviceGrant(url.Values{"device_code": {d.DeviceCode}, "resource": {resourceURL}}), "cli", tvSecret)
	if st != 200 || tok.RefreshToken != "" || tok.IDToken != "" || tok.Scope != "mcp:tools" || atClaims(t, tok.AccessToken).Audience != resourceURL {
		t.Errorf("cli token: %d %+v", st, tok)
	}

	_, out := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	var disc metadata
	out.into(&disc)
	if disc.DeviceAuthorizationEndpoint != e.issuer+"/device_authorization" ||
		!slices.Contains(disc.GrantTypesSupported, config.GrantDeviceCode) || !slices.Contains(disc.GrantTypesSupported, config.GrantTokenExchange) {
		t.Errorf("discovery: %v %v", disc.DeviceAuthorizationEndpoint, disc.GrantTypesSupported)
	}
}

func TestDevicePolicyAndSignIn(t *testing.T) {
	// tv admits example.com users only: someone else's approval denies the device.
	e := newEnv(t, deviceYAML())
	e.idp.setUser(fakeUser{Sub: "carol", Email: "carol@elsewhere.org", Name: "Carol", Verified: true})
	d := e.startDevice("tv", nil)
	b := e.browser()
	_, out := b.send("/api/v1/device", userCodeBody{d.UserCode})
	if u := b.follow(out.Redirect); u.Path != "/ui/error" || u.Query().Get("code") != "access_denied" {
		t.Errorf("refused user: %s", u)
	}
	if st, out := e.requestToken(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}}), "", ""); st != 400 || out.Error != "access_denied" {
		t.Errorf("poll after a refused user: %d %v", st, out)
	}

	// An approval is only as good as the sign-in that gave it.
	e.idp.setUser(fakeUser{Sub: "alice-sub", Email: "alice@example.com", Name: "Alice", Verified: true})
	b = e.browser()
	d = e.startDevice("tv", nil)
	b.approveDevice(d.UserCode, "allow")
	execDB(t, e, `UPDATE sessions SET revoked_at = 1`)
	if st, out := e.requestToken(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}}), "", ""); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("after sign-out: %d %v", st, out)
	}

	// Approval needs the interaction's CSRF token.
	d = e.startDevice("tv", nil)
	b = e.browser()
	_, out = b.send("/api/v1/device", userCodeBody{d.UserCode})
	u := b.follow(out.Redirect)
	id := u.Query().Get("i")
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/device", "wrong", decisionBody{"allow"}); st != 403 {
		t.Errorf("approval without CSRF: %d", st)
	}
	// Another browser can't open it.
	if st, _ := e.browser().interaction(id); st != 403 {
		t.Errorf("another browser: %d", st)
	}
}

func TestDeviceUserCodeGuessing(t *testing.T) {
	e := newEnv(t, deviceYAML(), "trusted_proxies: [127.0.0.1]\n")
	d := e.startDevice("tv", nil)
	b := e.from("203.0.113.7")
	for i := range deviceGuessesPerMinute {
		if st, out := b.send("/api/v1/device", userCodeBody{"BCDF-GHJK"}); st != 400 || out.Error != "invalid_code" {
			t.Fatalf("guess %d: %d %v", i, st, out)
		}
	}
	// Out of guesses: even the right code is refused from there for now.
	if st, out := b.send("/api/v1/device", userCodeBody{d.UserCode}); st != 429 || out.Error != "rate_limited" {
		t.Errorf("after the guesses: %d %v", st, out)
	}
	// Elsewhere it works.
	if st, out := e.from("198.51.100.9").send("/api/v1/device", userCodeBody{d.UserCode}); st != 200 {
		t.Errorf("another network: %d %v", st, out)
	}
	// Malformed codes count as wrong ones and aren't looked up.
	for _, c := range []string{"", "AEIOU123", "BCDF-GHJK-LMNP", "ＢＣＤＦＧＨＪＫ"} {
		if store.NormalizeUserCode(c) != "" {
			t.Errorf("%q normalized", c)
		}
	}
}

// With redis configured, wrong user codes count there, so every instance sees them.
func TestDeviceUserCodeGuessingShared(t *testing.T) {
	mr := miniredis.RunT(t)
	e := newEnv(t, deviceYAML(), "trusted_proxies: [127.0.0.1]\nredis: {url: \"redis://"+mr.Addr()+"\"}\n")
	d := e.startDevice("tv", nil)
	b := e.from("203.0.113.7")
	for i := range deviceGuessesPerMinute {
		if st, out := b.send("/api/v1/device", userCodeBody{"BCDF-GHJK"}); st != 400 || out.Error != "invalid_code" {
			t.Fatalf("guess %d: %d %v", i, st, out)
		}
	}
	// Another instance: its own count is empty, Redis's isn't.
	e.gh.limits["device_guess"] = limits.NewLimiter(deviceGuessesPerMinute)
	if st, out := b.send("/api/v1/device", userCodeBody{d.UserCode}); st != 429 || out.Error != "rate_limited" {
		t.Errorf("after the guesses, on another instance: %d %v", st, out)
	}
	if st, _ := e.from("198.51.100.9").send("/api/v1/device", userCodeBody{d.UserCode}); st != 200 {
		t.Errorf("another network: %d", st)
	}
}

func TestDeviceRealms(t *testing.T) {
	dc := `"` + config.GrantDeviceCode + `"`
	envs := newRealmsEnv(t, `
realms:
  - id: default
    issuer: "{base}"
    clients:
      - {client_id: tv, grant_types: [`+dc+`], access: {any_user: true}}
  - id: acme
    issuer: "{base}/realms/acme"
    clients:
      - {client_id: tv, grant_types: [`+dc+`], access: {any_user: true}}
`)
	def, acme := envs["default"], envs["acme"]
	d := acme.startDevice("tv", nil)
	if d.VerificationURI != acme.issuer+"/device" {
		t.Errorf("verification_uri: %v", d.VerificationURI)
	}
	// The default realm doesn't know acme's codes.
	if st, out := def.browser().send("/api/v1/device", userCodeBody{d.UserCode}); st != 400 || out.Error != "invalid_code" {
		t.Errorf("acme's code in the default realm: %d %v", st, out)
	}
	if st, out := def.requestToken(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}}), "", ""); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("acme's device code in the default realm: %d %v", st, out)
	}
	acme.browser().approveDevice(d.UserCode, "allow")
	st, tok := acme.requestToken(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}}), "", "")
	if st != 200 || atClaims(t, tok.AccessToken).Issuer != acme.issuer {
		t.Errorf("acme token: %d %+v", st, tok)
	}
}
