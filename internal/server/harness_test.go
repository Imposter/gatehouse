package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/metrics"
	"github.com/Imposter/gatehouse/internal/password"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/store/storetest"
	"github.com/Imposter/gatehouse/internal/telemetry"
)

// ---- fake upstream OpenID provider --------------------------------------------------------

type fakeUser struct {
	Sub, Email, Name string
	Verified         bool
}

type fakeIdP struct {
	t      *testing.T
	srv    *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	user   fakeUser
	codes  map[string]fakeCode
	logins int
	deny   bool
	prompt string // the last /authorize request's prompt
	maxAge string // ... and max_age
	stale  bool   // report an old auth_time, like a provider that ignores prompt=login
}

type fakeCode struct {
	user      fakeUser
	nonce     string
	challenge string
	redirect  string
}

var testKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

// fakeIdPMetadata is the fake provider's discovery document.
type fakeIdPMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	IDTokenSigningAlgs    []string `json:"id_token_signing_alg_values_supported"`
	ResponseTypes         []string `json:"response_types_supported"`
	SubjectTypes          []string `json:"subject_types_supported"`
}

// fakeIDClaims are the claims of the fake provider's ID tokens.
type fakeIDClaims struct {
	jwt.Claims
	AuthTime      int64  `json:"auth_time"`
	Nonce         string `json:"nonce"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
}

func newFakeIdP(t *testing.T) *fakeIdP {
	f := &fakeIdP{t: t, key: testKey, codes: map[string]fakeCode{}, user: fakeUser{Sub: "alice-sub", Email: "alice@example.com", Name: "Alice", Verified: true}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(fakeIdPMetadata{
			Issuer:                f.srv.URL,
			AuthorizationEndpoint: f.srv.URL + "/authorize",
			TokenEndpoint:         f.srv.URL + "/token",
			JWKSURI:               f.srv.URL + "/jwks",
			IDTokenSigningAlgs:    []string{"RS256"},
			ResponseTypes:         []string{"code"},
			SubjectTypes:          []string{"public"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "up1", Algorithm: "RS256", Use: "sig"}}})
	})
	// /authorize signs the current fake user in without a page.
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
			http.Error(w, "upstream expects PKCE and a nonce", 400)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.prompt, f.maxAge = q.Get("prompt"), q.Get("max_age")
		f.logins++
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := url.Values{"state": {q.Get("state")}}
		if f.deny {
			v.Set("error", "access_denied")
		} else {
			code := store.NewSecret()
			f.codes[code] = fakeCode{user: f.user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
			v.Set("code", code)
		}
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		c, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || r.PostForm.Get("redirect_uri") != c.redirect {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(oauthError{Error: "invalid_grant"})
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: f.key, KeyID: "up1"}}, nil)
		now := time.Now()
		f.mu.Lock()
		authTime := now.Unix()
		if f.stale {
			authTime = now.Add(-time.Hour).Unix()
		}
		f.mu.Unlock()
		idt, _ := jwt.Signed(signer).Claims(fakeIDClaims{
			Claims: jwt.Claims{
				Issuer: f.srv.URL, Subject: c.user.Sub, Audience: jwt.Audience{"upstream-client"},
				IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			},
			AuthTime: authTime, Nonce: c.nonce, Email: c.user.Email, EmailVerified: c.user.Verified, Name: c.user.Name,
		}).Serialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tokenResponse{AccessToken: "upstream-at", TokenType: "Bearer", ExpiresIn: 300, IDToken: idt})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) setUser(u fakeUser) { f.mu.Lock(); f.user = u; f.mu.Unlock() }

// ---- CIMD documents served through a fake transport --------------------------------------

type cimdDocs struct {
	mu    sync.Mutex
	docs  map[string]string
	hits  map[string]int
	extra func(*http.Request) *http.Response
}

func (c *cimdDocs) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits[r.URL.String()]++
	body, ok := c.docs[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)),
		Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"max-age=600"}}, Request: r}, nil
}

const claudeCodeCIMD = "https://claude.ai/oauth/claude-code-client-metadata"
const claudeWebCIMD = "https://claude.ai/oauth/mcp-oauth-client-metadata"

func defaultCIMD() *cimdDocs {
	return &cimdDocs{hits: map[string]int{}, docs: map[string]string{
		claudeCodeCIMD: `{"client_id":"` + claudeCodeCIMD + `","client_name":"Claude Code","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],
			"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`,
		claudeWebCIMD: `{"client_id":"` + claudeWebCIMD + `","client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],
			"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`,
	}}
}

// ---- Gatehouse under test -----------------------------------------------------------------

type env struct {
	// With "#configfile" in the YAML, the config is written to configFile and the server
	// changes entities there; reloads counts the changes applied (each a load of the file).
	configFile string
	reloads    int
	t          *testing.T
	idp        *fakeIdP
	srv        *httptest.Server
	gh         *Server
	cfg        *config.Config
	store      *store.Store
	keys       *keys.Set
	cimd       *cimdDocs
	jwks       *cimdDocs // documents served at jwks_uri URLs
	mail       *fakeMailer
	issuer     string
	webCSec    string // the web client's secret
	// hooks receives back-channel notifications: at {hooks} in the test's YAML, and as the
	// transport of metadata-document and registered clients' ones.
	hooks *hookServer
	// pwned is the fake breached-password API (passwords.breach_check).
	pwned *fakePwned
	// captcha is the fake captcha provider's siteverify endpoint.
	captcha *fakeCaptcha
	// sms is the fake text message provider (Twilio's APIs, and a webhook at {sms}/hook).
	sms *fakeSMS
	// sendgrid is the fake SendGrid API; it hands mail to mail.
	sendgrid *fakeSendGrid
	// attest stands in for Apple's App Attest and Google's key attestation.
	attest *fakeAttest
	// apple is the fake Sign in with Apple, when the YAML has {apple_key} (see appleYAML).
	apple *fakeApple
	// metrics are the server's (every test env records them, as a server with metrics on),
	// read by prom (the Prometheus exposition).
	metrics *metrics.Metrics
	prom    http.Handler
	// spans records every span the server makes (every test env traces every request).
	spans *tracetest.SpanRecorder
}

const (
	resourceURL = "https://mcp.example.com/mcp"
	otherRes    = "https://other.example.com/api"
	webRedirect = "https://app.example.com/callback"
	adminToken  = "admin-token-for-tests"
)

type envOpt func(cfg *string)

func newEnv(t *testing.T, extraYAML ...string) *env {
	t.Helper()
	e := &env{t: t, idp: newFakeIdP(t), cimd: defaultCIMD(), jwks: &cimdDocs{hits: map[string]int{}, docs: map[string]string{}}, webCSec: "web-secret-value", hooks: newHookServer(t), pwned: newFakePwned(t), captcha: newFakeCaptcha(t), sms: newFakeSMS(t)}
	for i, x := range extraYAML {
		extraYAML[i] = strings.ReplaceAll(strings.ReplaceAll(x, "{hooks}", e.hooks.srv.URL), "{sms}", e.sms.srv.URL)
		if strings.Contains(x, "{apple_key}") {
			e.apple = newFakeApple(t)
			extraYAML[i] = strings.ReplaceAll(extraYAML[i], "{apple_key}", e.apple.p8())
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.issuer = "http://localhost:" + fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	dir := t.TempDir()
	yaml := fmt.Sprintf(`
issuer: %s
data_dir: %s
upstreams:
  - id: test
    name: Test IdP
    issuer: %s
    client_id: upstream-client
    client_secret: upstream-secret
    scopes: [openid, email, profile]
#upstreams+
resources:
  - url: %s
    name: Example MCP
    scopes: [mcp:tools]
    access: {domains: [example.com]}
  - url: %s
    name: Other API
    access: {emails: [bob@example.com]}
%sclients:
  - client_id: web
    name: Web App
    secret_hash: %s
    redirect_uris: [%s]
    post_logout_redirect_uris: [https://app.example.com/bye]
    access: {any_user: true}
    first_party: true
  - client_id: spa
    name: Single Page App
    redirect_uris: [https://spa.example.com/cb]
    resources: [%s]
    access: {domains: [example.com]}
%sroles:
  admin: {emails: [alice@example.com]}
#roles+
admin:
  token_hash: %s
#admin+
rate_limits: {authorize: 1000, token: 1000, api: 1000, register: 1000, login: 1000}
signing: {algorithms: [ES256, RS256, EdDSA]}
cimd: {allowed_hosts: [claude.ai], consent_skip_hosts: [claude.ai]}
`, e.issuer, dir, e.idp.srv.URL, resourceURL, otherRes, "%s", config.HashSecret(e.webCSec), webRedirect, resourceURL, "%s", config.HashSecret(adminToken))
	// Entries starting "upstreams+:", "resources+:" or "clients+:" add to those lists,
	// "roles+:" to the roles and "admin+:" to the admin settings (indented two spaces).
	var moreUpstreams, moreResources, moreClients, moreRoles, moreAdmin string
	var rest []string
	for _, x := range extraYAML {
		if u, ok := strings.CutPrefix(x, "upstreams+:\n"); ok {
			moreUpstreams += u
		} else if r, ok := strings.CutPrefix(x, "resources+:\n"); ok {
			moreResources += r
		} else if c, ok := strings.CutPrefix(x, "clients+:\n"); ok {
			moreClients += c
		} else if r, ok := strings.CutPrefix(x, "roles+:\n"); ok {
			moreRoles += r
		} else if a, ok := strings.CutPrefix(x, "admin+:\n"); ok {
			moreAdmin += a
		} else {
			rest = append(rest, x)
		}
	}
	yaml = strings.Replace(yaml, "#upstreams+\n", moreUpstreams, 1)
	yaml = strings.Replace(yaml, "#roles+\n", moreRoles, 1)
	yaml = strings.Replace(yaml, "#admin+\n", moreAdmin, 1)
	yaml = strings.Replace(yaml, "%s", moreResources, 1)
	yaml = strings.Replace(yaml, "%s", moreClients, 1)
	extraYAML = rest
	accounts := false
	for _, x := range extraYAML {
		yaml += x
		accounts = accounts || strings.Contains(x, "local:") || strings.Contains(x, "passkeys:")
	}
	if !accounts {
		// Most tests are about the OAuth flows with an upstream provider only.
		yaml += "local: {enabled: false}\npasskeys: {enabled: false}\n"
	}
	cfg, err := config.Parse([]byte(yaml), dir)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg = cfg
	os.MkdirAll(cfg.DataDir, 0o700)
	st, err := store.Open(storetest.Database(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e.store = st
	copyTestKeys(t, cfg.Signing.KeysDir) // RSA key generation is slow; reuse one set
	ks, err := keys.Load(cfg.Signing.KeysDir, cfg.Signing.Algs(), cfg.Signing.DefaultAlg(), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.keys = ks
	ui := fstest.MapFS{
		"index.html":           {Data: []byte(`<!doctype html><html lang="en"><head><meta name="gh-theme" /><title>Sign in</title></head><noscript>This page needs JavaScript.</noscript></html>`)},
		"assets/app-1.js":      {Data: []byte("console.log(1)")},
		"assets/style-1.css":   {Data: []byte(strings.Repeat(".a{color:red}", 200))},
		"assets/inter-1.woff2": {Data: []byte("wOF2\x00\x01\x00\x00")},
	}
	e.mail = &fakeMailer{}
	e.sendgrid = newFakeSendGrid(t, e.mail)
	opts := Options{UpstreamHTTPClient: e.idp.srv.Client(), CIMDTransport: e.cimd, JWKSTransport: e.jwks, BackchannelTransport: e.hooks, BreachCheckURL: e.pwned.srv.URL + "/range/", CaptchaVerifyURL: e.captcha.srv.URL + "/siteverify", SMSBaseURL: e.sms.srv.URL, SendGridBaseURL: e.sendgrid.srv.URL, TwilioEmailBaseURL: newFakeTwilioEmail(t, e.mail).URL, UI: ui, Logger: slog.New(slog.DiscardHandler)}
	opts.AppleURL = e.apple.url()
	e.attest = newFakeAttest(t)
	opts.AttestRoots, opts.AndroidStatusURL = e.attest.roots(), e.attest.status.URL
	reader, prom, err := telemetry.PrometheusReader()
	if err != nil {
		t.Fatal(err)
	}
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { mp.Shutdown(context.Background()) })
	if e.metrics, err = metrics.New(mp, "test"); err != nil {
		t.Fatal(err)
	}
	e.prom = prom
	opts.Metrics = e.metrics
	e.spans = tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(e.spans), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	opts.TracerProvider = tp
	if err := st.DB().Use(telemetry.GormTracing{Tracer: tp}); err != nil {
		t.Fatal(err)
	}
	if e.cfg.SMTP.Enabled() {
		opts.Mailer = e.mail
	}
	if strings.Contains(yaml, "#configfile") {
		e.configFile = filepath.Join(dir, "gatehouse.yaml")
		if err := os.WriteFile(e.configFile, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		opts.ConfigFile = e.configFile
		opts.Reload = func() error {
			e.reloads++
			_, err := config.Load(e.configFile)
			return err
		}
	}
	gh, err := New(cfg, st, ks, opts)
	if err != nil {
		t.Fatal(err)
	}
	e.gh = gh
	e.mail.idle = func() { gh.waitMail(5 * time.Second) }
	if gh.mailer != nil {
		e.startMail(t)
	}
	if _, err := RegisterMetrics(e.metrics, gh); err != nil {
		t.Fatal(err)
	}
	e.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: Instrument(gh, e.metrics, tp)}}
	e.srv.Start()
	t.Cleanup(e.srv.Close)
	return e
}

// startMail runs the server's mail worker until the test ends (newEnv does when smtp is
// configured; a test that turns mail on later calls it after setting the mailer).
func (e *env) startMail(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.gh.RunMail(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done }) // before the store closes
}

// ---- a browser: a cookie jar, redirects followed by hand ----------------------------------

type browser struct {
	e   *env
	c   *http.Client
	jar *cookiejar.Jar
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{e: e, jar: jar, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *browser) get(u string) *http.Response {
	b.e.t.Helper()
	res, err := b.c.Get(u)
	if err != nil {
		b.e.t.Fatal(err)
	}
	res.Body.Close()
	return res
}

// follow follows redirects until one leaves Gatehouse and the fake IdP (the client's
// redirect URI) or lands on a UI page; it returns that final URL.
func (b *browser) follow(u string) *url.URL {
	b.e.t.Helper()
	for range 20 {
		res := b.get(u)
		if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
			b.e.t.Fatalf("GET %s: status %d, want a redirect", u, res.StatusCode)
		}
		next, _ := res.Request.URL.Parse(res.Header.Get("Location"))
		if !strings.HasPrefix(next.String(), b.e.issuer) && !strings.HasPrefix(next.String(), b.e.idp.srv.URL) {
			return next
		}
		if strings.HasPrefix(next.String(), b.e.issuer+"/ui/") {
			return next
		}
		u = next.String()
	}
	b.e.t.Fatal("too many redirects")
	return nil
}

// reply is a JSON response body. What most tests check is decoded: the error (of the UI
// API or OAuth), and the UI API's redirect or next sign-in stage. A test decodes the body
// into the response's own type for the rest (into, as).
type reply struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
	LoginURL    string `json:"login_url"`
	Redirect    string `json:"redirect"`
	Stage       string `json:"stage"`
	t           testing.TB
	body        []byte
}

func readReply(t testing.TB, res *http.Response) reply {
	t.Helper()
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	r := reply{t: t, body: body}
	json.Unmarshal(body, &r) // not every body is a JSON object; into reports what it needs
	return r
}

// into decodes the body into v, failing the test if it doesn't fit.
func (r reply) into(v any) {
	r.t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		r.t.Fatalf("decoding %s: %v", r.body, err)
	}
}

func (r reply) String() string { return strings.TrimSpace(string(r.body)) }

// as decodes a reply into T.
func as[T any](r reply) T {
	r.t.Helper()
	var v T
	r.into(&v)
	return v
}

// call sends a JSON API request the way the UI does.
func (b *browser) call(method, path, csrf string, body any) (int, reply) {
	b.e.t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = strings.NewReader(string(raw))
	}
	req, _ := http.NewRequest(method, b.e.issuer+path, r)
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return res.StatusCode, readReply(b.e.t, res)
}

// send posts to an unauthenticated endpoint the way the UI does.
func (b *browser) send(path string, body any) (int, reply) {
	b.e.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", b.e.issuer+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gatehouse", "1")
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return res.StatusCode, readReply(b.e.t, res)
}

// postForm posts a form to an OAuth endpoint, with HTTP Basic client authentication when
// user is set, and any extra headers.
func (e *env) postForm(path string, form url.Values, user, pass string, hdr map[string]string) (int, reply) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.issuer+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return res.StatusCode, readReply(e.t, res)
}

// fetchJSON GETs a JSON document, with a bearer token when one is given.
func fetchJSON(t *testing.T, u, bearer string) (int, reply) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, readReply(t, res)
}

// interactionView is what GET /api/v1/interactions/{id} tells the UI, all stages together.
type interactionView struct {
	Stage        string         `json:"stage"`
	CSRF         string         `json:"csrf"`
	Theme        string         `json:"theme"`
	Client       *apiClient     `json:"client"`
	User         *apiUser       `json:"user"`
	Scopes       []string       `json:"scopes"`
	Resource     *apiResource   `json:"resource"`
	RedirectHost string         `json:"redirect_host"`
	Loopback     bool           `json:"loopback"`
	Methods      []string       `json:"methods"`
	Providers    []apiProvider  `json:"providers"`
	Reauth       bool           `json:"reauth"`
	Passkeys     bool           `json:"passkeys"`
	Local        *localSettings `json:"local"`
	Captcha      *apiCaptcha    `json:"captcha"`
}

type localSettings struct {
	Enabled           bool            `json:"enabled"`
	Directory         bool            `json:"directory"`
	Signup            bool            `json:"signup"`
	SignupDomains     []string        `json:"signup_domains"`
	Forgot            bool            `json:"forgot"`
	PasswordMinLength int             `json:"password_min_length"`
	PasswordPolicy    password.Policy `json:"password_policy"`
	EmailCode         bool            `json:"email_code"`
	MagicLink         bool            `json:"magic_link"`
	EmailSignup       bool            `json:"email_signup"`
}

// interaction loads the interaction the browser is at.
func (b *browser) interaction(id string) (int, interactionView) {
	b.e.t.Helper()
	st, out := b.call("GET", "/api/v1/interactions/"+id, "", nil)
	var ix interactionView
	if st == 200 {
		out.into(&ix)
	}
	return st, ix
}

// account loads the account page.
func (b *browser) account() (int, apiAccountPage) {
	b.e.t.Helper()
	st, out := b.call("GET", "/api/v1/account", "", nil)
	var acc apiAccountPage
	if st == 200 {
		out.into(&acc)
	}
	return st, acc
}

// metadata is the part of the discovery documents the tests check.
type metadata struct {
	Issuer                                     string   `json:"issuer"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	RegistrationEndpoint                       string   `json:"registration_endpoint"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint"`
	DeviceAuthorizationEndpoint                string   `json:"device_authorization_endpoint"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	IntrospectionEndpointAuthMethodsSupported  []string `json:"introspection_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
	AuthorizationResponseISSParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	CertificateBoundAccessTokens               *bool    `json:"tls_client_certificate_bound_access_tokens"`
	ResponseModesSupported                     []string `json:"response_modes_supported"`
	AuthorizationSigningAlgValuesSupported     []string `json:"authorization_signing_alg_values_supported"`
	PAREndpoint                                string   `json:"pushed_authorization_request_endpoint"`
	RequirePAR                                 bool     `json:"require_pushed_authorization_requests"`
	RequestParameterSupported                  bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported               *bool    `json:"request_uri_parameter_supported"`
	RequestObjectSigningAlgValuesSupported     []string `json:"request_object_signing_alg_values_supported"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported"`
}

// introspection is an introspection response (RFC 7662).
type introspection struct {
	Active        bool     `json:"active"`
	TokenType     string   `json:"token_type"`
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      string   `json:"aud"`
	ClientID      string   `json:"client_id"`
	Scope         string   `json:"scope"`
	IssuedAt      int64    `json:"iat"`
	NotBefore     int64    `json:"nbf"`
	Expiry        int64    `json:"exp"`
	JTI           string   `json:"jti"`
	GrantID       string   `json:"grant_id"`
	AuthTime      int64    `json:"auth_time"`
	Email         string   `json:"email"`
	EmailVerified *bool    `json:"email_verified"`
	Roles         []string `json:"roles"`
	Cnf           *cnf     `json:"cnf"`
	Act           *actor   `json:"act"`
}

// introspect asks the introspection endpoint about a token.
func (e *env) introspect(token, user, pass string) (int, introspection) {
	e.t.Helper()
	st, out := e.postForm("/introspect", url.Values{"token": {token}}, user, pass, nil)
	var in introspection
	if st == 200 {
		out.into(&in)
	}
	return st, in
}

// ---- OAuth client helpers -----------------------------------------------------------------

type authReq struct {
	clientID, redirect, scope, resource, state, nonce, prompt string
	verifier                                                  string
	extra                                                     url.Values
}

func pkce() (verifier, challenge string) {
	verifier = store.NewSecret() + store.NewSecret()[:11]
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func (e *env) authorizeURL(a *authReq) string {
	if a.verifier == "" {
		a.verifier, _ = pkce()
	}
	sum := sha256.Sum256([]byte(a.verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {a.clientID},
		"redirect_uri":          {a.redirect},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	if a.state == "" {
		a.state = "st-" + store.NewID()
	}
	q.Set("state", a.state)
	for k, v := range map[string]string{"scope": a.scope, "resource": a.resource, "nonce": a.nonce, "prompt": a.prompt} {
		if v != "" {
			q.Set(k, v)
		}
	}
	for k, v := range a.extra {
		q[k] = v
	}
	return e.issuer + "/authorize?" + q.Encode()
}

type consentBody struct {
	Decision string `json:"decision"`
	Remember bool   `json:"remember"`
}

// consent approves the consent page the browser landed on and returns the client redirect.
func (b *browser) consent(at *url.URL, decision string, remember bool) *url.URL {
	b.e.t.Helper()
	if at.Path != "/ui/consent" {
		b.e.t.Fatalf("expected the consent page, got %s", at)
	}
	id := at.Query().Get("i")
	st, ix := b.interaction(id)
	if st != 200 || ix.Stage != "consent" {
		b.e.t.Fatalf("interaction: %d %+v", st, ix)
	}
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/consent", ix.CSRF, consentBody{decision, remember})
	if st != 200 {
		b.e.t.Fatalf("consent: %d %v", st, out)
	}
	u, _ := url.Parse(out.Redirect)
	return u
}

// codeFrom checks the redirect back to the client and returns the code.
func (e *env) codeFrom(u *url.URL, a *authReq) string {
	e.t.Helper()
	q := u.Query()
	if q.Get("error") != "" {
		e.t.Fatalf("authorization error: %s (%s)", q.Get("error"), q.Get("error_description"))
	}
	if q.Get("state") != a.state || q.Get("iss") != e.issuer || q.Get("code") == "" {
		e.t.Fatalf("bad redirect %s", u)
	}
	return q.Get("code")
}

// tokenReply is a token endpoint response: the tokens, or the error.
type tokenReply struct {
	tokenResponse
	oauthError
}

func (e *env) requestToken(form url.Values, basicUser, basicPass string) (int, tokenReply) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(url.QueryEscape(basicUser), url.QueryEscape(basicPass))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		e.t.Errorf("token response Cache-Control = %q", res.Header.Get("Cache-Control"))
	}
	var out tokenReply
	readReply(e.t, res).into(&out)
	return res.StatusCode, out
}

// redeemCode exchanges an authorization code for tokens.
func (e *env) redeemCode(a *authReq, code string) (int, tokenReply) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {a.redirect}, "code_verifier": {a.verifier}}
	if a.resource != "" {
		form.Set("resource", a.resource)
	}
	if a.clientID == "web" {
		return e.requestToken(form, "web", e.webCSec)
	}
	form.Set("client_id", a.clientID)
	return e.requestToken(form, "", "")
}

func (e *env) refreshTokens(clientID, rt, resource string) (int, tokenReply) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	if resource != "" {
		form.Set("resource", resource)
	}
	if clientID == "web" {
		return e.requestToken(form, "web", e.webCSec)
	}
	form.Set("client_id", clientID)
	return e.requestToken(form, "", "")
}

// jwtPayload decodes a JWT's payload into v without verifying it (tests verify separately).
func jwtPayload(t *testing.T, tok string, v any) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("JWT payload %s: %v", raw, err)
	}
}

// atClaims are an access token's claims, idtClaims an ID token's.
func atClaims(t *testing.T, tok string) (c AccessClaims) {
	t.Helper()
	jwtPayload(t, tok, &c)
	return c
}

func idtClaims(t *testing.T, tok string) (c idClaims) {
	t.Helper()
	jwtPayload(t, tok, &c)
	return c
}

func (e *env) ctx() context.Context { return context.Background() }

// loginTokens runs the authorization request through login (and consent, when shown) and
// returns the tokens.
func (b *browser) loginTokens(a *authReq) tokenReply {
	b.e.t.Helper()
	u := b.follow(b.e.authorizeURL(a))
	if u.Path == "/ui/consent" {
		u = b.consent(u, "allow", false)
	}
	code := b.e.codeFrom(u, a)
	st, tok := b.e.redeemCode(a, code)
	if st != 200 {
		b.e.t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

// ---- captured email -----------------------------------------------------------------------

type sentMail struct{ To, Subject, Body, HTML string }

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
	idle func() // waits until the server has handed over all queued mail
}

func (m *fakeMailer) Send(_ context.Context, to string, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{to, msg.Subject, msg.Text, msg.HTML})
	return nil
}

// waitFor returns the latest email to `to` whose subject contains `subject` (sending runs
// in the background).
func (m *fakeMailer) waitFor(t *testing.T, to, subject string) sentMail {
	t.Helper()
	if m.idle != nil {
		m.idle() // so "latest" is the newest message, not just the first to arrive
	}
	for range 200 {
		m.mu.Lock()
		for i := len(m.sent) - 1; i >= 0; i-- {
			if m.sent[i].To == to && strings.Contains(m.sent[i].Subject, subject) {
				x := m.sent[i]
				m.mu.Unlock()
				return x
			}
		}
		m.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no email to %s about %q", to, subject)
	return sentMail{}
}

func (m *fakeMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

func (m *fakeMailer) countTo(to string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, x := range m.sent {
		if x.To == to {
			n++
		}
	}
	return n
}

// linkToken pulls the #token=... out of an email.
func linkToken(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, "#token=")
	if i < 0 {
		t.Fatalf("no link in %q", body)
	}
	tok := body[i+len("#token="):]
	if j := strings.IndexAny(tok, " \n"); j >= 0 {
		tok = tok[:j]
	}
	return tok
}

var (
	testKeysOnce sync.Once
	testKeysDir  string
)

// copyTestKeys fills dir with keys generated once per test run.
func copyTestKeys(t *testing.T, dir string) {
	t.Helper()
	testKeysOnce.Do(func() {
		d, err := os.MkdirTemp("", "gatehouse-test-keys")
		if err != nil {
			panic(err)
		}
		if _, err := keys.Load(d, keys.Supported, keys.Supported[0], nil); err != nil {
			panic(err)
		}
		testKeysDir = d
	})
	os.MkdirAll(dir, 0o700)
	entries, _ := os.ReadDir(testKeysDir)
	for _, en := range entries {
		raw, _ := os.ReadFile(filepath.Join(testKeysDir, en.Name()))
		os.WriteFile(filepath.Join(dir, en.Name()), raw, 0o600)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if testKeysDir != "" {
		os.RemoveAll(testKeysDir)
	}
	os.Exit(code)
}
