package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"

	"github.com/Imposter/gatehouse/internal/config"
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
func (e *env) startDevice(clientID string, extra url.Values) map[string]any {
	e.t.Helper()
	st, out := e.post("/device_authorization", merge(url.Values{"client_id": {clientID}}, extra), "", "", nil)
	if st != 200 {
		e.t.Fatalf("device authorization: %d %v", st, out)
	}
	return out
}

// pollReady lets the next poll through at once (instead of waiting out the interval).
func (e *env) pollReady() {
	e.t.Helper()
	if err := e.store.DB().Exec(`UPDATE device_codes SET last_polled_at = 0`).Error; err != nil {
		e.t.Fatal(err)
	}
}

// approveDevice enters the user code in the browser, signs in if needed, and decides.
func (b *browser) approveDevice(userCode, decision string) map[string]any {
	b.e.t.Helper()
	st, out := b.public("/api/v1/device", map[string]any{"user_code": userCode})
	if st != 200 {
		b.e.t.Fatalf("user code: %d %v", st, out)
	}
	u := b.follow(out["redirect"].(string))
	if !strings.HasSuffix(u.Path, "/ui/device") || u.Query().Get("i") == "" {
		b.e.t.Fatalf("expected the device page, got %s", u)
	}
	id := u.Query().Get("i")
	st, ix := b.api("GET", "/api/v1/interactions/"+id, "", nil)
	if st != 200 || ix["stage"] != "device" {
		b.e.t.Fatalf("interaction: %d %v", st, ix)
	}
	st, out = b.api("POST", "/api/v1/interactions/"+id+"/device", ix["csrf"].(string), map[string]any{"decision": decision})
	if st != 200 {
		b.e.t.Fatalf("decision: %d %v", st, out)
	}
	return ix
}

func TestDeviceFlow(t *testing.T) {
	e := newEnv(t, deviceYAML())
	d := e.startDevice("tv", url.Values{"scope": {"openid email"}})
	userCode, _ := d["user_code"].(string)
	if len(userCode) != 9 || userCode[4] != '-' || store.NormalizeUserCode(userCode) == "" || strings.Trim(userCode, store.UserCodeAlphabet+"-") != "" {
		t.Errorf("user code %q", userCode)
	}
	if d["verification_uri"] != e.issuer+"/device" || d["verification_uri_complete"] != e.issuer+"/device?user_code="+userCode ||
		d["interval"] != float64(5) || d["expires_in"] != float64(600) || d["device_code"] == "" {
		t.Errorf("device authorization: %v", d)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM device_codes WHERE device_hash = ?`, store.Hash(d["device_code"].(string))); n != 1 {
		t.Errorf("device code not stored hashed: %d", n)
	}
	poll := url.Values{"client_id": {"tv"}, "device_code": {d["device_code"].(string)}}

	// Polling: pending, then too fast.
	if st, out := e.token(deviceGrant(poll), "", ""); st != 400 || out["error"] != "authorization_pending" {
		t.Errorf("first poll: %d %v", st, out)
	}
	if st, out := e.token(deviceGrant(poll), "", ""); st != 400 || out["error"] != "slow_down" {
		t.Errorf("fast poll: %d %v", st, out)
	}
	if n := countRows(t, e, `SELECT interval_seconds FROM device_codes`); n != 10 {
		t.Errorf("interval after slow_down: %d", n)
	}
	// Another client can't redeem it.
	if st, out := e.token(deviceGrant(merge(poll, url.Values{"client_id": {"spa"}})), "", ""); st != 400 || out["error"] != "unauthorized_client" {
		t.Errorf("client without the grant: %d %v", st, out)
	}
	if st, out := e.token(deviceGrant(url.Values{"device_code": {d["device_code"].(string)}}), "cli", tvSecret); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("another device client: %d %v", st, out)
	}

	// The verification URI opens the UI's page with the code filled in.
	b := e.browser()
	if res := b.get(d["verification_uri_complete"].(string)); res.StatusCode != 303 || res.Header.Get("Location") != e.issuer+"/ui/device?code="+userCode {
		t.Errorf("verification URI: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res := b.get(e.issuer + "/device?user_code=<script>"); res.Header.Get("Location") != e.issuer+"/ui/device" {
		t.Errorf("a bad code is reflected: %s", res.Header.Get("Location"))
	}
	// Typed in lower case, without the dash: the user signs in and approves.
	ix := b.approveDevice(strings.ToLower(strings.ReplaceAll(userCode, "-", "")), "allow")
	cl, _ := ix["client"].(map[string]any)
	if cl["name"] != "Living Room TV" || ix["scopes"] == nil {
		t.Errorf("approval page: %v", ix)
	}
	e.pollReady()
	st, tok := e.token(deviceGrant(poll), "", "")
	if st != 200 || tok["refresh_token"] == nil || tok["id_token"] == nil || tok["scope"] != "openid email" {
		t.Fatalf("token: %d %v", st, tok)
	}
	at := claims(t, tok["access_token"].(string))
	idt := claims(t, tok["id_token"].(string))
	if at["client_id"] != "tv" || at["aud"] != "tv" || at["grant_id"] == nil || idt["aud"] != "tv" || idt["email"] != "alice@example.com" || idt["sid"] != nil {
		t.Errorf("claims: %v %v", at, idt)
	}
	if st, out := e.refresh("tv", tok["refresh_token"].(string), ""); st != 200 {
		t.Errorf("refresh: %d %v", st, out)
	}
	for _, ev := range []string{"device_code_issued", "device_approved", "grant_created"} {
		if evs, _ := e.store.AuditEvents(e.ctx(), ev, 5); len(evs) != 1 || evs[0].ClientID != "tv" {
			t.Errorf("audit %s: %v", ev, evs)
		}
	}
	// A device code works once; a replay revokes what it gave.
	e.pollReady()
	if st, out := e.token(deviceGrant(poll), "", ""); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("replay: %d %v", st, out)
	}
	if g, _ := e.store.Grant(e.ctx(), at["grant_id"].(string)); g == nil || g.RevokedAt == nil {
		t.Error("the replay didn't revoke the grant")
	}
	// The code can't be entered again.
	if st, out := b.public("/api/v1/device", map[string]any{"user_code": userCode}); st != 400 || out["error"] != "invalid_code" {
		t.Errorf("used code entered again: %d %v", st, out)
	}

	// Denied: the device hears access_denied. The browser is signed in now, so no sign-in.
	d = e.startDevice("tv", nil)
	poll = url.Values{"client_id": {"tv"}, "device_code": {d["device_code"].(string)}}
	st, out := b.public("/api/v1/device", map[string]any{"user_code": d["user_code"]})
	if st != 200 || !strings.HasPrefix(out["redirect"].(string), e.issuer+"/resume?") {
		t.Errorf("signed in already: %d %v", st, out)
	}
	b.approveDevice(d["user_code"].(string), "deny")
	if st, out := e.token(deviceGrant(poll), "", ""); st != 400 || out["error"] != "access_denied" {
		t.Errorf("denied: %d %v", st, out)
	}

	// Expired.
	d = e.startDevice("tv", nil)
	execDB(t, e, `UPDATE device_codes SET expires_at = 1 WHERE device_hash = ?`, store.Hash(d["device_code"].(string)))
	if st, out := e.token(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d["device_code"].(string)}}), "", ""); st != 400 || out["error"] != "expired_token" {
		t.Errorf("expired: %d %v", st, out)
	}
	if st, out := b.public("/api/v1/device", map[string]any{"user_code": d["user_code"]}); st != 400 || out["error"] != "invalid_code" {
		t.Errorf("expired code entered: %d %v", st, out)
	}
	// Unknown device code.
	if st, out := e.token(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {"nope"}}), "", ""); st != 400 || out["error"] != "invalid_grant" {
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
	st, out := b.public("/api/v1/device", map[string]any{"user_code": userCode})
	if st != 200 {
		b.e.t.Fatalf("user code: %d %v", st, out)
	}
	raw, _ := json.Marshal(out)
	var d deviceEntry
	if err := json.Unmarshal(raw, &d); err != nil {
		b.e.t.Fatal(err)
	}
	return d
}

// A first-party client skips the approval page: entering the code and signing in approve.
func TestDeviceFirstParty(t *testing.T) {
	e := newEnv(t, deviceYAML())
	b := e.browser()
	d := e.startDevice("fp-cli", nil)
	entry := b.enterDeviceCode(d["user_code"].(string))
	if entry.Client.Name != "Company CLI" || !entry.Client.FirstParty {
		t.Errorf("entry: %+v", entry)
	}
	// Not signed in: sign in, then straight to the success page.
	if u := b.follow(entry.Redirect); u.Path != "/ui/device" || u.Query().Get("done") != "approved" || u.Query().Get("i") != "" {
		t.Fatalf("after sign-in: %s", u)
	}
	poll := url.Values{"client_id": {"fp-cli"}, "device_code": {d["device_code"].(string)}}
	if st, tok := e.token(deviceGrant(poll), "", ""); st != 200 || tok["access_token"] == nil {
		t.Fatalf("token: %d %v", st, tok)
	}
	evs, _ := e.store.AuditEvents(e.ctx(), "device_approved", 5)
	if len(evs) != 1 || evs[0].ClientID != "fp-cli" || evs[0].Detail["approval"] != "first_party" {
		t.Errorf("audit: %+v", evs)
	}

	// Signed in already: entering the code approves it.
	d = e.startDevice("fp-cli", nil)
	entry = b.enterDeviceCode(d["user_code"].(string))
	if !strings.HasPrefix(entry.Redirect, e.issuer+"/resume?") {
		t.Fatalf("signed in: %s", entry.Redirect)
	}
	if u := b.follow(entry.Redirect); u.Query().Get("done") != "approved" {
		t.Fatalf("signed in: %s", u)
	}
	e.pollReady()
	if st, tok := e.token(deviceGrant(url.Values{"client_id": {"fp-cli"}, "device_code": {d["device_code"].(string)}}), "", ""); st != 200 {
		t.Errorf("token: %d %v", st, tok)
	}

	// A third-party client still gets the approval page, for the same signed-in user.
	d = e.startDevice("tv", nil)
	entry = b.enterDeviceCode(d["user_code"].(string))
	if entry.Client.FirstParty || entry.Client.Name != "Living Room TV" {
		t.Errorf("tv entry: %+v", entry)
	}
	if u := b.follow(entry.Redirect); u.Query().Get("i") == "" || u.Query().Get("done") != "" {
		t.Errorf("tv: %s", u)
	}
	b.approveDevice(d["user_code"].(string), "allow")
	evs, _ = e.store.AuditEvents(e.ctx(), "device_approved", 5)
	if len(evs) != 3 || evs[0].ClientID != "tv" || evs[0].Detail["approval"] != "user" {
		t.Errorf("audit: %+v", evs)
	}

	// The access policy still applies: someone outside it is refused, and the device denied.
	e.idp.setUser(fakeUser{Sub: "carol", Email: "carol@elsewhere.org", Name: "Carol", Verified: true})
	d = e.startDevice("fp-cli", nil)
	cb := e.browser()
	if u := cb.follow(cb.enterDeviceCode(d["user_code"].(string)).Redirect); u.Path != "/ui/error" || u.Query().Get("code") != "access_denied" {
		t.Errorf("refused user: %s", u)
	}
	if st, out := e.token(deviceGrant(url.Values{"client_id": {"fp-cli"}, "device_code": {d["device_code"].(string)}}), "", ""); st != 400 || out["error"] != "access_denied" {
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
		if st, out := e.post("/device_authorization", tc.form, tc.user, tc.pass, nil); st != tc.status || out["error"] != tc.err {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	if res := e.browser().get(e.issuer + "/device_authorization"); res.StatusCode != 405 {
		t.Errorf("GET: %d", res.StatusCode)
	}

	// A confidential client with a resource: the default scopes are the resource's.
	st, d := e.post("/device_authorization", url.Values{"resource": {resourceURL}}, "cli", tvSecret, nil)
	if st != 200 {
		t.Fatalf("cli: %d %v", st, d)
	}
	e.browser().approveDevice(d["user_code"].(string), "allow")
	st, tok := e.token(deviceGrant(url.Values{"device_code": {d["device_code"].(string)}, "resource": {resourceURL}}), "cli", tvSecret)
	if st != 200 || tok["refresh_token"] != nil || tok["id_token"] != nil || tok["scope"] != "mcp:tools" || claims(t, tok["access_token"].(string))["aud"] != resourceURL {
		t.Errorf("cli token: %d %v", st, tok)
	}

	disc := func() map[string]any {
		_, out := getJSON(t, e.issuer+"/.well-known/openid-configuration", "")
		return out
	}()
	if disc["device_authorization_endpoint"] != e.issuer+"/device_authorization" ||
		!strings.Contains(strings.Join(toStrings(disc["grant_types_supported"]), " "), config.GrantDeviceCode) ||
		!strings.Contains(strings.Join(toStrings(disc["grant_types_supported"]), " "), config.GrantTokenExchange) {
		t.Errorf("discovery: %v %v", disc["device_authorization_endpoint"], disc["grant_types_supported"])
	}
}

func TestDevicePolicyAndSignIn(t *testing.T) {
	// tv admits example.com users only: someone else's approval denies the device.
	e := newEnv(t, deviceYAML())
	e.idp.setUser(fakeUser{Sub: "carol", Email: "carol@elsewhere.org", Name: "Carol", Verified: true})
	d := e.startDevice("tv", nil)
	b := e.browser()
	_, out := b.public("/api/v1/device", map[string]any{"user_code": d["user_code"]})
	if u := b.follow(out["redirect"].(string)); u.Path != "/ui/error" || u.Query().Get("code") != "access_denied" {
		t.Errorf("refused user: %s", u)
	}
	if st, out := e.token(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d["device_code"].(string)}}), "", ""); st != 400 || out["error"] != "access_denied" {
		t.Errorf("poll after a refused user: %d %v", st, out)
	}

	// An approval is only as good as the sign-in that gave it.
	e.idp.setUser(fakeUser{Sub: "alice-sub", Email: "alice@example.com", Name: "Alice", Verified: true})
	b = e.browser()
	d = e.startDevice("tv", nil)
	b.approveDevice(d["user_code"].(string), "allow")
	execDB(t, e, `UPDATE sessions SET revoked_at = 1`)
	if st, out := e.token(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d["device_code"].(string)}}), "", ""); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("after sign-out: %d %v", st, out)
	}

	// Approval needs the interaction's CSRF token.
	d = e.startDevice("tv", nil)
	b = e.browser()
	_, out = b.public("/api/v1/device", map[string]any{"user_code": d["user_code"]})
	u := b.follow(out["redirect"].(string))
	id := u.Query().Get("i")
	if st, _ := b.api("POST", "/api/v1/interactions/"+id+"/device", "wrong", map[string]any{"decision": "allow"}); st != 403 {
		t.Errorf("approval without CSRF: %d", st)
	}
	// Another browser can't open it.
	if st, _ := e.browser().api("GET", "/api/v1/interactions/"+id, "", nil); st != 403 {
		t.Errorf("another browser: %d", st)
	}
}

func TestDeviceUserCodeGuessing(t *testing.T) {
	e := newEnv(t, deviceYAML(), "trusted_proxies: [127.0.0.1]\n")
	d := e.startDevice("tv", nil)
	b := e.from("203.0.113.7")
	for i := range deviceGuessesPerMinute {
		if st, out := b.public("/api/v1/device", map[string]any{"user_code": "BCDF-GHJK"}); st != 400 || out["error"] != "invalid_code" {
			t.Fatalf("guess %d: %d %v", i, st, out)
		}
	}
	// Out of guesses: even the right code is refused from there for now.
	if st, out := b.public("/api/v1/device", map[string]any{"user_code": d["user_code"]}); st != 429 || out["error"] != "rate_limited" {
		t.Errorf("after the guesses: %d %v", st, out)
	}
	// Elsewhere it works.
	if st, out := e.from("198.51.100.9").public("/api/v1/device", map[string]any{"user_code": d["user_code"]}); st != 200 {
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
		if st, out := b.public("/api/v1/device", map[string]any{"user_code": "BCDF-GHJK"}); st != 400 || out["error"] != "invalid_code" {
			t.Fatalf("guess %d: %d %v", i, st, out)
		}
	}
	// Another instance: its own count is empty, Redis's isn't.
	e.gh.limits["device_guess"] = newLimiter(deviceGuessesPerMinute)
	if st, out := b.public("/api/v1/device", map[string]any{"user_code": d["user_code"]}); st != 429 || out["error"] != "rate_limited" {
		t.Errorf("after the guesses, on another instance: %d %v", st, out)
	}
	if st, _ := e.from("198.51.100.9").public("/api/v1/device", map[string]any{"user_code": d["user_code"]}); st != 200 {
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
	if d["verification_uri"] != acme.issuer+"/device" {
		t.Errorf("verification_uri: %v", d["verification_uri"])
	}
	// The default realm doesn't know acme's codes.
	if st, out := def.browser().public("/api/v1/device", map[string]any{"user_code": d["user_code"]}); st != 400 || out["error"] != "invalid_code" {
		t.Errorf("acme's code in the default realm: %d %v", st, out)
	}
	if st, out := def.token(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d["device_code"].(string)}}), "", ""); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("acme's device code in the default realm: %d %v", st, out)
	}
	acme.browser().approveDevice(d["user_code"].(string), "allow")
	st, tok := acme.token(deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d["device_code"].(string)}}), "", "")
	if st != 200 || claims(t, tok["access_token"].(string))["iss"] != acme.issuer {
		t.Errorf("acme token: %d %v", st, tok)
	}
}
