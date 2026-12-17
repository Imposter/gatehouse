package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/store/storetest"

	"github.com/alicebob/miniredis/v2"
)

const acmeAdminToken = "acme-admin-token-for-tests"

// newRealmsEnv starts Gatehouse with the realms in realmsYAML (issuers written as {base},
// the listener's http://localhost:PORT, or {ip}, http://127.0.0.1:PORT) and returns an env
// per realm, all on one listener, database and upstream provider.
func newRealmsEnv(t *testing.T, realmsYAML string) map[string]*env {
	t.Helper()
	idp := newFakeIdP(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	dir := t.TempDir()
	webSecret := "web-secret-value"
	realmsYAML = strings.NewReplacer("{base}", "http://localhost:"+port, "{ip}", "http://127.0.0.1:"+port,
		"{web_hash}", config.HashSecret(webSecret), "{acme_admin}", config.HashSecret(acmeAdminToken)).Replace(realmsYAML)
	yaml := fmt.Sprintf(`
data_dir: %s
upstreams:
  - id: test
    name: Test IdP
    issuer: %s
    client_id: upstream-client
    client_secret: upstream-secret
admin: {token_hash: %s}
rate_limits: {authorize: 1000, token: 1000, api: 1000, register: 1000, login: 1000}
local: {enabled: false}
passkeys: {enabled: false}
signing: {algorithms: [ES256]}
`, dir, idp.srv.URL, config.HashSecret(adminToken)) + realmsYAML
	cfg, err := config.Parse([]byte(yaml), dir)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(cfg.DataDir, 0o700)
	st, err := store.Open(storetest.Database(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ui := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>ui</title>")}}
	envs := map[string]*env{}
	var servers []*Server
	for _, rc := range cfg.Realms() {
		ks, err := keys.Load(rc.Signing.KeysDir, rc.Signing.Algs(), rc.Signing.DefaultAlg(), nil)
		if err != nil {
			t.Fatal(err)
		}
		rs := st.Realm(rc.RealmID())
		gh, err := New(rc, rs, ks, Options{UpstreamHTTPClient: idp.srv.Client(), CIMDTransport: defaultCIMD(), UI: ui, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		servers = append(servers, gh)
		envs[rc.RealmID()] = &env{t: t, idp: idp, gh: gh, cfg: rc, store: rs, keys: ks, issuer: rc.Issuer, webCSec: webSecret, mail: &fakeMailer{}}
	}
	router, err := NewRouter(servers...)
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: router}}
	srv.Start()
	t.Cleanup(srv.Close)
	for _, e := range envs {
		e.srv = srv
	}
	return envs
}

const twoRealms = `
realms:
  - id: default
    issuer: "{base}"
    clients:
      - {client_id: web, secret_hash: "{web_hash}", redirect_uris: ["https://app.example.com/callback"], access: {any_user: true}, first_party: true}
  - id: acme
    issuer: "{base}/realms/acme"
    admin: {token_hash: "{acme_admin}"}
    clients:
      - {client_id: web, secret_hash: "{web_hash}", redirect_uris: ["https://app.example.com/callback"], access: {any_user: true}, first_party: true}
`

func getJSON(t *testing.T, u, bearer string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// Two realms on one host: each its own issuer, keys, users and sessions, and nothing one
// issues works at the other.
func TestRealmsAreSeparate(t *testing.T) {
	envs := newRealmsEnv(t, twoRealms)
	def, acme := envs["default"], envs["acme"]

	for _, e := range []*env{def, acme} {
		st, disc := getJSON(t, e.issuer+"/.well-known/openid-configuration", "")
		if st != 200 || disc["issuer"] != e.issuer || disc["token_endpoint"] != e.issuer+"/token" {
			t.Fatalf("discovery for %s: %d %v", e.issuer, st, disc)
		}
	}
	// RFC 8414's well-known URL for an issuer with a path.
	if st, disc := getJSON(t, def.issuer+"/.well-known/oauth-authorization-server/realms/acme", ""); st != 200 || disc["issuer"] != acme.issuer {
		t.Errorf("RFC 8414 discovery for acme: %d %v", st, disc)
	}
	if def.keys.KID() == acme.keys.KID() {
		t.Fatal("the realms share a signing key")
	}

	// The same person signs in to each realm, and gets an account in each.
	b := def.browser()
	defTok := b.fullLogin(&authReq{clientID: "web", redirect: webRedirect, scope: "openid email"})
	ab := *b
	ab.e = acme // the same browser (cookie jar), at acme
	logins := def.idp.logins
	acmeTok := ab.fullLogin(&authReq{clientID: "web", redirect: webRedirect, scope: "openid email"})
	if def.idp.logins != logins+1 {
		t.Error("the default realm's session signed the browser in to acme")
	}
	dc, ac := claims(t, defTok["id_token"].(string)), claims(t, acmeTok["id_token"].(string))
	if dc["iss"] != def.issuer || ac["iss"] != acme.issuer || dc["sub"] == ac["sub"] {
		t.Fatalf("id tokens: %v / %v", dc, ac)
	}
	// Each realm's session has a cookie of its own name.
	u, _ := url.Parse(def.issuer + "/realms/acme/")
	names := map[string]bool{}
	for _, c := range b.jar.Cookies(u) {
		names[c.Name] = true
	}
	if !names["gh_session"] || !names["gh_session-acme"] {
		t.Errorf("cookies at acme: %v", names)
	}

	// Tokens of one realm are worth nothing at the other.
	if st, out := acme.refresh("web", defTok["refresh_token"].(string), ""); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("default's refresh token at acme: %d %v", st, out)
	}
	if st, _ := getJSON(t, acme.issuer+"/userinfo", defTok["access_token"].(string)); st != 401 {
		t.Errorf("default's access token at acme's userinfo: %d", st)
	}
	if st, _ := getJSON(t, acme.issuer+"/userinfo", acmeTok["access_token"].(string)); st != 200 {
		t.Errorf("acme's own access token: %d", st)
	}
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
	code := def.codeFrom(b.follow(def.authorizeURL(a)), a)
	if st, out := acme.exchange(a, code); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("default's code at acme: %d %v", st, out)
	}
	if st, _ := def.exchange(a, code); st != 200 {
		t.Errorf("the code at its own realm after the attempt: %d", st)
	}

	// Admin: the realm's own token works there only; the server-wide one everywhere.
	users := func(e *env, token string) (int, int) {
		st, out := getJSON(t, e.issuer+"/admin/api/v1/users", token)
		list, _ := out["users"].([]any)
		return st, len(list)
	}
	if st, n := users(acme, acmeAdminToken); st != 200 || n != 1 {
		t.Errorf("acme's admin at acme: %d, %d users", st, n)
	}
	if st, _ := users(def, acmeAdminToken); st != 401 {
		t.Errorf("acme's admin token at the default realm: %d", st)
	}
	if st, n := users(def, adminToken); st != 200 || n != 1 {
		t.Errorf("the server's admin at default: %d, %d users", st, n)
	}
	if st, n := users(acme, adminToken); st != 200 || n != 1 {
		t.Errorf("the server's admin at acme: %d, %d users", st, n)
	}
	// An ID from another realm is not found.
	acmeUser := ac["sub"].(string)
	req, _ := http.NewRequest("DELETE", def.issuer+"/admin/api/v1/users/"+acmeUser, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 404 {
		t.Errorf("deleting acme's user through the default realm: %v %v", err, res.StatusCode)
	}
	if _, err := acme.store.User(acme.ctx(), acmeUser); err != nil {
		t.Errorf("acme's user is gone: %v", err)
	}
	if st, _ := getJSON(t, def.issuer+"/healthz", ""); st != 200 {
		t.Errorf("healthz: %d", st)
	}
}

// Realms on different hosts share a listener: each host serves its own realm only, and
// /healthz answers on any host.
func TestRealmsByHost(t *testing.T) {
	envs := newRealmsEnv(t, `
realms:
  - id: one
    issuer: "{base}/one"
    clients: [{client_id: web, redirect_uris: ["https://app.example.com/callback"], access: {any_user: true}}]
  - id: two
    issuer: "{ip}"
    clients: [{client_id: web, redirect_uris: ["https://app.example.com/callback"], access: {any_user: true}}]
`)
	one, two := envs["one"], envs["two"]
	for _, e := range []*env{one, two} {
		if st, disc := getJSON(t, e.issuer+"/.well-known/openid-configuration", ""); st != 200 || disc["issuer"] != e.issuer {
			t.Errorf("discovery for %s: %d %v", e.issuer, st, disc)
		}
	}
	// two's routes are not served on one's host, nor one's on two's.
	base := strings.TrimSuffix(one.issuer, "/one")
	if st, _ := getJSON(t, base+"/.well-known/openid-configuration", ""); st != 404 {
		t.Errorf("two's discovery on one's host: %d", st)
	}
	if st, _ := getJSON(t, two.issuer+"/one/.well-known/openid-configuration", ""); st != 404 {
		t.Errorf("one's discovery on two's host: %d", st)
	}
	for _, h := range []string{base, two.issuer, "http://" + strings.TrimPrefix(two.issuer, "http://127.0.0.1")} {
		if st, _ := getJSON(t, h+"/healthz", ""); st != 200 {
			t.Errorf("healthz at %s: %d", h, st)
		}
	}
	if HealthPath(one.cfg) != "/healthz" {
		t.Errorf("health path %s", HealthPath(one.cfg))
	}
}

// Every route sits under a first path segment that config.ReservedSegments lists, so the
// check that keeps one realm's routes from landing on another's knows them all.
func TestRoutesUnderReservedSegments(t *testing.T) {
	e := newEnv(t, "dcr: {enabled: true}\n")
	m := http.NewServeMux()
	e.gh.routes(m, "")
	// A ServeMux can't list its patterns: probe a path of each route instead.
	paths := []string{"/.well-known/openid-configuration", "/jwks.json", "/authorize", "/token", "/revoke", "/userinfo", "/logout",
		"/register", "/login/x", "/callback/x", "/account", "/resume", "/api/v1/config", "/theme/default/theme.json", "/ui/login",
		"/admin/api/v1/users", "/healthz"}
	for _, p := range paths {
		first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		found := false
		for _, s := range config.ReservedSegments {
			found = found || s == first
		}
		if !found {
			t.Errorf("route %s: %s is not in config.ReservedSegments", p, first)
		}
	}
	// And nothing outside them is routed.
	for _, p := range []string{"/unlisted", "/realms/x/token"} {
		req := httptest.NewRequest("GET", p, nil)
		if _, pattern := m.Handler(req); pattern != "" {
			t.Errorf("%s is routed (%s) though its first segment isn't reserved", p, pattern)
		}
	}
	for _, p := range paths {
		req := httptest.NewRequest("GET", p, nil)
		if _, pattern := m.Handler(req); pattern == "" {
			t.Errorf("%s is not routed: the list in this test is out of date", p)
		}
	}
}

// With several realms the rate limits and email quotas are the server's: requests at one
// realm spend the same allowance as at another.
func TestRealmsShareLimits(t *testing.T) {
	envs := newRealmsEnv(t, twoRealms)
	def, acme := envs["default"].gh, envs["acme"].gh
	if def.limits["login"] != acme.limits["login"] || def.mailQuota != acme.mailQuota {
		t.Fatal("the realms keep limits of their own")
	}
	l := acme.limits["login"]
	for l.allow("203.0.113.9") {
	}
	req := httptest.NewRequest("POST", envs["default"].issuer+"/api/v1/password/forgot", strings.NewReader("{}"))
	req.RemoteAddr = "203.0.113.9:1234"
	rec := httptest.NewRecorder()
	envs["default"].srv.Config.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("default realm after acme's login limit was spent: %d", rec.Code)
	}
}

// Every response gets HSTS when a realm is served over https, routed or not.
func TestRouterHSTSOnEveryResponse(t *testing.T) {
	envs := newRealmsEnv(t, twoRealms)
	router := envs["default"].srv.Config.Handler.(*Router)
	if router.hsts {
		t.Fatal("realms on http://localhost turned HSTS on")
	}
	router.hsts = true // as if one of them were https
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("GET", "/no/such/route", nil))
	if rec.Code != 404 || rec.Header().Get("Strict-Transport-Security") == "" {
		t.Errorf("unrouted response: %d, HSTS %q", rec.Code, rec.Header().Get("Strict-Transport-Security"))
	}
}

// Each realm's worker sends its own realm's mail (with the realm's smtp settings), and the
// realms' queues don't hold each other up.
func TestRealmsMailSeparate(t *testing.T) {
	envs := newRealmsEnv(t, twoRealms)
	mailers := map[string]*flakyMailer{}
	for id, e := range envs {
		mailers[id] = &flakyMailer{}
		e.gh.mailer = mailers[id]
	}
	envs["default"].gh.deliverMail("a@example.com", letter{Subject: "default"})
	envs["acme"].gh.deliverMail("a@example.com", letter{Subject: "acme"})
	for _, e := range envs {
		e.startMail(t)
	}
	for _, e := range envs {
		e.gh.waitMail(5 * time.Second)
	}
	if strings.Join(mailers["default"].sent, " ") != "a@example.com:default" || strings.Join(mailers["acme"].sent, " ") != "a@example.com:acme" {
		t.Fatalf("default sent %v, acme sent %v", mailers["default"].sent, mailers["acme"].sent)
	}
}

// The realms share one Redis client, as they share the limits.
func TestRealmsShareRedis(t *testing.T) {
	mr := miniredis.RunT(t)
	envs := newRealmsEnv(t, "redis: {url: \"redis://"+mr.Addr()+"\"}\n"+twoRealms)
	if envs["default"].gh.shared == nil || envs["default"].gh.shared != envs["acme"].gh.shared {
		t.Fatal("the realms don't share the Redis client")
	}
}
