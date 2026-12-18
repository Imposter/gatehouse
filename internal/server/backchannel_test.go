package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/verifier"
)

// OpenID Connect Back-Channel Logout 1.0, and the notification outbox it shares with CIBA
// pings.

// hookServer is a client's back-channel endpoint: it records what it is sent and answers
// with the statuses queued in answers (then 200). It serves on a loopback URL (for
// configured clients) and as a transport (for metadata-document and registered clients).
type hookServer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	calls   []hookCall
	answers []int
}

type hookCall struct {
	URL, Auth, ContentType string
	Body                   []byte
}

func newHookServer(t *testing.T) *hookServer {
	h := &hookServer{}
	h.srv = httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hookServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u := *r.URL
	if u.Host == "" {
		u.Scheme, u.Host = "http", r.Host
	}
	h.mu.Lock()
	h.calls = append(h.calls, hookCall{URL: u.String(), Auth: r.Header.Get("Authorization"), ContentType: r.Header.Get("Content-Type"), Body: body})
	status := http.StatusOK
	if len(h.answers) > 0 {
		status, h.answers = h.answers[0], h.answers[1:]
	}
	h.mu.Unlock()
	w.WriteHeader(status)
}

func (h *hookServer) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h.serve(rec, r)
	return rec.Result(), nil
}

func (h *hookServer) answer(statuses ...int) {
	h.mu.Lock()
	h.answers = append(h.answers, statuses...)
	h.mu.Unlock()
}

// take returns what was received since the last take.
func (h *hookServer) take() []hookCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.calls
	h.calls = nil
	return out
}

// logoutTokenClaims are what a test reads from a logout token.
type logoutTokenClaims struct {
	jwt.Claims
	SessionID string                     `json:"sid"`
	Nonce     *string                    `json:"nonce"`
	Events    map[string]json.RawMessage `json:"events"` // a JSON object keyed by event URI
}

// logoutTokens verifies the logout tokens among calls (with Gatehouse's keys) and returns
// their claims, by the URL they were sent to.
func (e *env) logoutTokens(calls []hookCall) map[string][]logoutTokenClaims {
	e.t.Helper()
	out := map[string][]logoutTokenClaims{}
	for _, c := range calls {
		if c.ContentType != "application/x-www-form-urlencoded" {
			e.t.Fatalf("logout sent as %q", c.ContentType)
		}
		form, err := url.ParseQuery(string(c.Body))
		if err != nil || len(form) != 1 {
			e.t.Fatalf("logout body %q", c.Body)
		}
		raw := form.Get("logout_token")
		tok, err := jwt.ParseSigned(raw, keys.Supported)
		if err != nil {
			e.t.Fatal(err)
		}
		if typ := tok.Headers[0].ExtraHeaders[jose.HeaderType]; typ != "logout+jwt" {
			e.t.Errorf("logout token typ %v", typ)
		}
		var lc logoutTokenClaims
		if err := e.keys.Verify(raw, keys.TypLogout, &lc); err != nil {
			e.t.Fatalf("logout token doesn't verify: %v", err)
		}
		out[c.URL] = append(out[c.URL], lc)
	}
	return out
}

func checkLogoutToken(t *testing.T, e *env, lc logoutTokenClaims, aud, sub, sid string) {
	t.Helper()
	if lc.Issuer != e.issuer || !lc.Audience.Contains(aud) || len(lc.Audience) != 1 || lc.Subject != sub || lc.SessionID != sid {
		t.Errorf("logout token: iss %s aud %v sub %s sid %s, want aud %s sub %s sid %s", lc.Issuer, lc.Audience, lc.Subject, lc.SessionID, aud, sub, sid)
	}
	if lc.ID == "" || lc.IssuedAt == nil || lc.Expiry == nil || lc.Expiry.Time().Sub(lc.IssuedAt.Time()) > 2*time.Minute {
		t.Errorf("logout token jti/iat/exp: %+v", lc.Claims)
	}
	if lc.Nonce != nil {
		t.Error("a logout token must not have a nonce")
	}
	if ev, ok := lc.Events["http://schemas.openid.net/event/backchannel-logout"]; !ok || string(ev) != "{}" || len(lc.Events) != 1 {
		t.Errorf("events %v", lc.Events)
	}
}

const rpSecret = "rp-secret-value"

func backchannelYAML() string {
	return "clients+:\n" + `  - client_id: rp
    name: Relying Party
    secret_hash: "` + config.HashSecret(rpSecret) + `"
    redirect_uris: [https://rp.example.com/cb]
    access: {any_user: true}
    first_party: true
    backchannel_logout_uri: {hooks}/rp/logout
    backchannel_logout_session_required: true
  - client_id: rp2
    name: Second RP
    secret_hash: "` + config.HashSecret(rpSecret) + `"
    redirect_uris: [https://rp2.example.com/cb]
    access: {any_user: true}
    first_party: true
    signing_alg: EdDSA
    backchannel_logout_uri: {hooks}/rp2/logout
`
}

// rpLogin signs the browser in to a confidential client and returns its tokens.
func (b *browser) rpLogin(clientID, redirect string) tokenReply {
	b.e.t.Helper()
	a := &authReq{clientID: clientID, redirect: redirect, scope: "openid"}
	u := b.follow(b.e.authorizeURL(a))
	code := b.e.codeFrom(u, a)
	st, tok := b.e.requestToken(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {a.redirect}, "code_verifier": {a.verifier}}, clientID, rpSecret)
	if st != 200 {
		b.e.t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

func sidOf(t *testing.T, idToken string) string {
	t.Helper()
	sid := idtClaims(t, idToken).SessionID
	if sid == "" {
		t.Fatal("ID token has no sid")
	}
	return sid
}

func TestBackchannelLogoutOnRPInitiatedLogout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	tok := b.rpLogin("rp", "https://rp.example.com/cb")
	tok2 := b.rpLogin("rp2", "https://rp2.example.com/cb")
	// One session, two clients: the same sid in both ID tokens, and recorded for each.
	sid := sidOf(t, tok.IDToken)
	if sidOf(t, tok2.IDToken) != sid {
		t.Error("one session's ID tokens have different sids")
	}
	sub := idtClaims(t, tok.IDToken).Subject
	if n := countRows(t, e, `SELECT COUNT(*) FROM rp_sessions WHERE sid = ?`, sid); n != 2 {
		t.Fatalf("recorded clients: %d", n)
	}
	// A client without a back-channel logout URI isn't recorded.
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	if n := countRows(t, e, `SELECT COUNT(*) FROM rp_sessions`); n != 2 {
		t.Errorf("recorded clients after web: %d", n)
	}
	// Signing in again as the same user (a new session) keeps the clients, with their sid.
	b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid", prompt: "login"})
	e.gh.waitDeliveries(time.Second)
	if calls := e.hooks.take(); len(calls) != 0 {
		t.Fatalf("signing in again sent %d logouts", len(calls))
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM rp_sessions WHERE sid = ?`, sid); n != 2 {
		t.Fatalf("clients after signing in again: %d", n)
	}

	// RP-initiated logout ends the session: both clients are sent a logout token.
	u := b.follow(e.issuer + "/logout")
	id := u.Query().Get("i")
	st, ix := b.interaction(id)
	if st != 200 {
		t.Fatal(st)
	}
	if st, _ := b.call("POST", "/api/v1/interactions/"+id+"/logout", ix.CSRF, nil); st != 200 {
		t.Fatal(st)
	}
	e.gh.waitDeliveries(5 * time.Second)
	got := e.logoutTokens(e.hooks.take())
	if len(got[e.hooks.srv.URL+"/rp/logout"]) != 1 || len(got[e.hooks.srv.URL+"/rp2/logout"]) != 1 {
		t.Fatalf("logout tokens: %v", got)
	}
	checkLogoutToken(t, e, got[e.hooks.srv.URL+"/rp/logout"][0], "rp", sub, sid)
	checkLogoutToken(t, e, got[e.hooks.srv.URL+"/rp2/logout"][0], "rp2", sub, sid)
	if n := countRows(t, e, `SELECT COUNT(*) FROM rp_sessions`); n != 0 {
		t.Errorf("clients still recorded after logout: %d", n)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM audit WHERE event = 'backchannel_logout_delivered'`); n != 2 {
		t.Errorf("delivered audit events: %d", n)
	}
}

func TestBackchannelLogoutAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	b.rpLogin("rp2", "https://rp2.example.com/cb")
	s, _ := e.store.UserSessions(e.ctx(), userID(t, e, "alice@example.com"))
	if _, err := e.store.RevokeSession(e.ctx(), s[0].IDHash, ""); err != nil {
		t.Fatal(err)
	}
	e.gh.waitDeliveries(5 * time.Second)
	calls := e.hooks.take()
	if len(calls) != 1 {
		t.Fatalf("calls %d", len(calls))
	}
	form, _ := url.ParseQuery(string(calls[0].Body))
	tok, err := jwt.ParseSigned(form.Get("logout_token"), keys.Supported)
	if err != nil || tok.Headers[0].Algorithm != "EdDSA" {
		t.Errorf("rp2's logout token alg: %v %v", tok, err)
	}
}

func TestBackchannelLogoutOfUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	tok := b.rpLogin("rp", "https://rp.example.com/cb")
	b.rpLogin("rp2", "https://rp2.example.com/cb")
	sid := sidOf(t, tok.IDToken)
	uid := userID(t, e, "alice@example.com")

	// An administrator disables the user: each client hears of the session (sub and sid);
	// rp2, which doesn't require a sid, also of the user as a whole (sub only).
	res := adminReq(t, e, "POST", "/admin/api/v1/users/"+uid+"/disable")
	if res != 204 {
		t.Fatalf("disable: %d", res)
	}
	e.gh.waitDeliveries(5 * time.Second)
	got := e.logoutTokens(e.hooks.take())
	rp, rp2 := got[e.hooks.srv.URL+"/rp/logout"], got[e.hooks.srv.URL+"/rp2/logout"]
	if len(rp) != 1 || len(rp2) != 2 {
		t.Fatalf("rp %d rp2 %d tokens", len(rp), len(rp2))
	}
	checkLogoutToken(t, e, rp[0], "rp", uid, sid)
	sids := map[string]bool{}
	for _, lc := range rp2 {
		checkLogoutToken(t, e, lc, "rp2", uid, lc.SessionID)
		sids[lc.SessionID] = true
	}
	if !sids[sid] || !sids[""] {
		t.Errorf("rp2's tokens: sids %v", sids)
	}
}

func TestBackchannelLogoutOnGrantRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	tok := b.rpLogin("rp2", "https://rp2.example.com/cb")
	b.rpLogin("rp", "https://rp.example.com/cb")
	sid := sidOf(t, tok.IDToken)
	st, acc := b.account()
	if st != 200 {
		t.Fatal(st)
	}
	var grant string
	for _, app := range acc.Apps {
		if app.Client.ID == "rp2" {
			grant = app.GrantID
		}
	}
	// The user disconnects rp2: only rp2 is logged out (session and user); rp stays.
	if st, _ := b.call("DELETE", "/api/v1/account/grants/"+grant, acc.CSRF, nil); st != 204 {
		t.Fatal(st)
	}
	e.gh.waitDeliveries(5 * time.Second)
	got := e.logoutTokens(e.hooks.take())
	if len(got) != 1 || len(got[e.hooks.srv.URL+"/rp2/logout"]) != 2 {
		t.Fatalf("tokens %v", got)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM rp_sessions WHERE client_id = 'rp' AND sid = ?`, sid); n != 1 {
		t.Errorf("rp's session was forgotten: %d", n)
	}
	// The client revoking its own refresh token logs nobody out.
	tok = b.rpLogin("rp2", "https://rp2.example.com/cb")
	if st, _ := e.postForm("/revoke", url.Values{"token": {tok.RefreshToken}}, "rp2", rpSecret, nil); st != 200 {
		t.Fatal(st)
	}
	e.gh.waitDeliveries(5 * time.Second)
	if calls := e.hooks.take(); len(calls) != 0 {
		t.Errorf("revocation by the client sent %d logouts", len(calls))
	}
}

func TestBackchannelLogoutDeleteUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	tok := b.rpLogin("rp", "https://rp.example.com/cb")
	uid := userID(t, e, "alice@example.com")
	if err := e.store.DeleteUser(e.ctx(), uid); err != nil {
		t.Fatal(err)
	}
	e.gh.waitDeliveries(5 * time.Second)
	got := e.logoutTokens(e.hooks.take())
	if len(got[e.hooks.srv.URL+"/rp/logout"]) != 1 {
		t.Fatalf("tokens %v", got)
	}
	checkLogoutToken(t, e, got[e.hooks.srv.URL+"/rp/logout"][0], "rp", uid, sidOf(t, tok.IDToken))
}

func TestBackchannelRetryAndGiveUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	b.rpLogin("rp", "https://rp.example.com/cb")
	// The client is down at first: the logout waits, and is retried later.
	e.hooks.answer(http.StatusServiceUnavailable)
	b.call("POST", "/api/v1/account/logout", accountCSRF(t, b), nil)
	if n, err := e.gh.deliverRound(context.Background()); n != 1 || err != nil {
		t.Fatalf("round: %d %v", n, err)
	}
	if calls := e.hooks.take(); len(calls) != 1 {
		t.Fatalf("calls %d", len(calls))
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM backchannel_outbox WHERE attempts = 1 AND claimed_until = 0 AND next_at > ?`, time.Now().Unix()); n != 1 {
		t.Fatalf("not rescheduled: %d", n)
	}
	if n, _ := e.gh.deliverRound(context.Background()); n != 0 {
		t.Error("retried before its time")
	}
	e.store.DB().Exec(`UPDATE backchannel_outbox SET next_at = 0`)
	e.gh.waitDeliveries(5 * time.Second)
	if calls := e.hooks.take(); len(calls) != 1 {
		t.Fatalf("retry calls %d", len(calls))
	}

	// A refusal (400) is final: given up and audited.
	b.rpLogin("rp", "https://rp.example.com/cb")
	e.hooks.answer(http.StatusBadRequest)
	b.call("POST", "/api/v1/account/logout", accountCSRF(t, b), nil)
	e.gh.waitDeliveries(5 * time.Second)
	if calls := e.hooks.take(); len(calls) != 1 {
		t.Fatalf("calls %d", len(calls))
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM audit WHERE event = 'backchannel_logout_failed'`); n != 1 {
		t.Errorf("failed audit events: %d", n)
	}
	// So is one past its time.
	e.store.EnqueueDelivery(e.ctx(), &store.Delivery{Kind: store.DeliverLogout, ClientID: "rp", Subject: "u", SID: "s"}, -time.Second)
	e.gh.waitDeliveries(5 * time.Second)
	if calls := e.hooks.take(); len(calls) != 0 {
		t.Errorf("an expired logout was sent")
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM audit WHERE event = 'backchannel_logout_failed'`); n != 2 {
		t.Errorf("failed audit events: %d", n)
	}
	// Two workers (instances) never deliver the same logout twice.
	b.rpLogin("rp", "https://rp.example.com/cb")
	b.call("POST", "/api/v1/account/logout", accountCSRF(t, b), nil)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); e.gh.deliverRound(context.Background()) }()
	}
	wg.Wait()
	e.gh.waitDeliveries(5 * time.Second)
	if calls := e.hooks.take(); len(calls) != 1 {
		t.Errorf("concurrent workers delivered %d times", len(calls))
	}
}

func accountCSRF(t *testing.T, b *browser) string {
	t.Helper()
	st, acc := b.account()
	if st != 200 {
		t.Fatalf("account: %d", st)
	}
	return acc.CSRF
}

func adminReq(t *testing.T, e *env, method, path string) int {
	t.Helper()
	req, _ := http.NewRequest(method, e.issuer+path, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestBackchannelDiscovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	res, err := http.Get(e.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var doc struct {
		Logout        bool     `json:"backchannel_logout_supported"`
		LogoutSession bool     `json:"backchannel_logout_session_supported"`
		CIBAEndpoint  string   `json:"backchannel_authentication_endpoint"`
		CIBAModes     []string `json:"backchannel_token_delivery_modes_supported"`
		UserCode      *bool    `json:"backchannel_user_code_parameter_supported"`
		CIBAAlgs      []string `json:"backchannel_authentication_request_signing_alg_values_supported"`
		Grants        []string `json:"grant_types_supported"`
	}
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Logout || !doc.LogoutSession || doc.CIBAEndpoint != e.issuer+"/bc-authorize" || strings.Join(doc.CIBAModes, " ") != "poll ping" ||
		doc.UserCode == nil || *doc.UserCode || len(doc.CIBAAlgs) == 0 || !strings.Contains(strings.Join(doc.Grants, " "), config.GrantCIBA) {
		t.Errorf("discovery: %+v", doc)
	}
}

// Registered clients may name a back-channel logout URI on a host redirect URIs may use;
// their logout tokens go through the guarded transport.
func TestBackchannelLogoutRegisteredClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "dcr: {enabled: true, redirect_hosts: [app.example.org]}\n")
	register := func(meta string) (int, reply) {
		res, err := http.Post(e.issuer+"/register", "application/json", bytes.NewBufferString(meta))
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, readReply(t, res)
	}
	for _, bad := range []string{"https://evil.example.com/logout", "http://app.example.org/logout", "https://app.example.org/logout#x"} {
		if st, out := register(`{"redirect_uris":["https://app.example.org/cb"],"backchannel_logout_uri":"` + bad + `"}`); st != 400 {
			t.Errorf("%s: %d %v", bad, st, out)
		}
	}
	if st, _ := register(`{"redirect_uris":["https://app.example.org/cb"],"backchannel_logout_session_required":true}`); st != 400 {
		t.Errorf("session_required without a URI: %d", st)
	}
	st, raw := register(`{"redirect_uris":["https://app.example.org/cb"],"backchannel_logout_uri":"https://app.example.org/logout","backchannel_logout_session_required":true}`)
	if st != 201 {
		t.Fatalf("register: %d %v", st, raw)
	}
	out := as[dcrResponse](raw)
	if out.BackchannelLogoutURI != "https://app.example.org/logout" || out.BackchannelLogoutSessionRequired == nil || !*out.BackchannelLogoutSessionRequired {
		t.Fatalf("register: %+v", out)
	}
	cl, err := e.gh.resolveClient(e.ctx(), out.ClientID)
	if err != nil || cl.BackchannelLogoutURI != "https://app.example.org/logout" || !cl.BackchannelLogoutSessionRequired {
		t.Fatalf("resolved: %+v %v", cl, err)
	}
	// Its logout goes out through the guarded transport (here, the test's).
	e.store.EnqueueDelivery(e.ctx(), &store.Delivery{Kind: store.DeliverLogout, ClientID: cl.ID, Subject: "u1", SID: "s1"}, time.Hour)
	// A logout of a whole user isn't sent to it: it needs a sid.
	e.store.EnqueueDelivery(e.ctx(), &store.Delivery{Kind: store.DeliverLogout, ClientID: cl.ID, Subject: "u1"}, time.Hour)
	e.gh.waitDeliveries(5 * time.Second)
	got := e.logoutTokens(e.hooks.take())
	if len(got["https://app.example.org/logout"]) != 1 {
		t.Fatalf("tokens %v", got)
	}
	checkLogoutToken(t, e, got["https://app.example.org/logout"][0], cl.ID, "u1", "s1")
}

func TestBackchannelLogoutConfig(t *testing.T) {
	base := "issuer: https://id.example.com\nupstreams: [{id: g, issuer: https://accounts.google.com, client_id: x, client_secret: y}]\nclients:\n  - client_id: a\n    secret_hash: \"" + config.HashSecret("s") + "\"\n    access: {any_user: true}\n"
	for name, extra := range map[string]string{
		"http":                "    redirect_uris: [https://a.example.com/cb]\n    backchannel_logout_uri: http://a.example.com/logout\n",
		"fragment":            "    redirect_uris: [https://a.example.com/cb]\n    backchannel_logout_uri: https://a.example.com/logout#x\n",
		"no code grant":       "    grant_types: [\"" + config.GrantCIBA + "\"]\n    backchannel_logout_uri: https://a.example.com/logout\n",
		"session, no URI":     "    redirect_uris: [https://a.example.com/cb]\n    backchannel_logout_session_required: true\n",
		"CIBA mode, no grant": "    redirect_uris: [https://a.example.com/cb]\n    backchannel_token_delivery_mode: poll\n",
	} {
		if _, err := config.Parse([]byte(base+extra), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, ok := range []string{
		"    redirect_uris: [https://a.example.com/cb]\n    backchannel_logout_uri: https://a.example.com/logout\n",
		"    redirect_uris: [https://a.example.com/cb]\n    backchannel_logout_uri: http://127.0.0.1:8080/logout\n",
	} {
		if _, err := config.Parse([]byte(base+ok), t.TempDir()); err != nil {
			t.Errorf("refused: %v", err)
		}
	}
}

// The verifier package (and so examples/backchannel-logout-go) accepts Gatehouse's logout
// tokens, for the client they're addressed to only, and the sid is the ID token's.
func TestLogoutTokenPassesVerifier(t *testing.T) {
	t.Parallel()
	e := newEnv(t, backchannelYAML())
	b := e.browser()
	tok := b.rpLogin("rp2", "https://rp2.example.com/cb")
	var id struct {
		Sub string `json:"sub"`
		SID string `json:"sid"`
	}
	jwtPayload(t, tok.IDToken, &id)
	s, _ := e.store.UserSessions(e.ctx(), userID(t, e, "alice@example.com"))
	if _, err := e.store.RevokeSession(e.ctx(), s[0].IDHash, ""); err != nil {
		t.Fatal(err)
	}
	e.gh.waitDeliveries(5 * time.Second)
	calls := e.hooks.take()
	if len(calls) != 1 {
		t.Fatalf("calls %d", len(calls))
	}
	form, _ := url.ParseQuery(string(calls[0].Body))
	raw := form.Get("logout_token")
	v, _ := verifier.New(verifier.Config{Issuer: e.issuer, Audience: "rp2"})
	lc, err := v.VerifyLogout(e.ctx(), raw)
	if err != nil || id.SID == "" || lc.SessionID != id.SID || lc.Subject != id.Sub {
		t.Fatalf("verify: %v %+v, ID token sub %s sid %s", err, lc, id.Sub, id.SID)
	}
	other, _ := verifier.New(verifier.Config{Issuer: e.issuer, Audience: "rp"})
	if _, err := other.VerifyLogout(e.ctx(), raw); err == nil {
		t.Error("another client's verifier accepted it")
	}
	if _, err := v.VerifyLogout(e.ctx(), tok.IDToken); err == nil {
		t.Error("an ID token passed for a logout token")
	}
	if _, err := v.Verify(e.ctx(), raw); err == nil {
		t.Error("a logout token passed for an access token")
	}
}
