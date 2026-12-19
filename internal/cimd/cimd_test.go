package cimd

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
)

type memCache struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (c *memCache) CachedCIMD(_ context.Context, id string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b, ok := c.m[id]; ok {
		return b, nil
	}
	return nil, errors.New("miss")
}

func (c *memCache) CacheCIMD(_ context.Context, id string, doc []byte, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[id] = doc
	return nil
}

type rt func(*http.Request) *http.Response

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func resp(status int, ctype, body string, hdr ...string) *http.Response {
	h := http.Header{"Content-Type": {ctype}}
	for i := 0; i+1 < len(hdr); i += 2 {
		h.Set(hdr[i], hdr[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

func cimdConfig(t *testing.T) *config.CIMD {
	cfg, err := config.Parse([]byte(`
issuer: https://auth.example.com
upstreams: [{id: g, issuer: "https://accounts.google.com", client_id: x, client_secret: y}]
cimd: {allowed_hosts: [claude.ai, tools.example.com], redirect_hosts: [claude.com]}
`), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &cfg.CIMD
}

const good = `{"client_id":"https://claude.ai/meta","client_name":"Claude","redirect_uris":["https://claude.ai/cb","https://claude.com/cb","http://127.0.0.1/cb"]}`

func TestCheckURL(t *testing.T) {
	f := New(cimdConfig(t), &memCache{m: map[string][]byte{}}, rt(func(*http.Request) *http.Response { return nil }))
	ok := []string{"https://claude.ai/meta", "https://CLAUDE.ai/oauth/x.json", "https://claude.ai:443/m"}
	bad := []string{
		"http://claude.ai/meta", "https://claude.ai/", "https://claude.ai", "https://evil.example.com/m",
		"https://claude.ai.evil.com/m", "https://user@claude.ai/m", "https://claude.ai/m?x=1", "https://claude.ai/m#f",
		"https://claude.ai:8443/m", "https://claude.ai/a/../b", "https://claude.ai/a%2F..%2Fb", "https://127.0.0.1/m",
	}
	for _, u := range ok {
		if _, err := f.CheckURL(u); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	for _, u := range bad {
		if _, err := f.CheckURL(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

// The document is fetched from the allowlisted host as configured, with the checked path.
func TestDocumentURL(t *testing.T) {
	f := New(cimdConfig(t), &memCache{m: map[string][]byte{}}, rt(func(*http.Request) *http.Response { return nil }))
	for in, want := range map[string]string{
		"https://claude.ai/meta":             "https://claude.ai/meta",
		"https://CLAUDE.ai:443/oauth/x.json": "https://claude.ai/oauth/x.json",
		"https://tools.example.com/a/b.json": "https://tools.example.com/a/b.json",
	} {
		if got, err := f.documentURL(in); err != nil || got != want {
			t.Errorf("documentURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := f.documentURL("https://evil.example.com/m"); err == nil {
		t.Error("a host off the allowlist got a URL")
	}
}

func TestFetchAndValidate(t *testing.T) {
	cases := []struct {
		name string
		res  *http.Response
		ok   bool
	}{
		{"good", resp(200, "application/json", good), true},
		{"wrong client_id", resp(200, "application/json", strings.Replace(good, "https://claude.ai/meta", "https://claude.ai/other", 1)), false},
		{"not JSON", resp(200, "text/html", good), false},
		{"404", resp(404, "application/json", good), false},
		{"redirect", resp(302, "application/json", "", "Location", "http://169.254.169.254/"), false},
		{"too big", resp(200, "application/json", good[:len(good)-1]+`,"x":"`+strings.Repeat("a", 20<<10)+`"}`), false},
		{"secret", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"client_secret":"s","client_name"`, 1)), false},
		{"auth method", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"token_endpoint_auth_method":"client_secret_basic","client_name"`, 1)), false},
		{"foreign redirect", resp(200, "application/json", strings.Replace(good, "https://claude.com/cb", "https://evil.example.com/cb", 1)), false},
		{"implicit", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"response_types":["token"],"client_name"`, 1)), false},
		{"no name", resp(200, "application/json", strings.Replace(good, `"client_name":"Claude",`, "", 1)), false},
		{"null secret", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"client_secret_expires_at":null,"client_name"`, 1)), false},
		{"name not a string", resp(200, "application/json", strings.Replace(good, `"client_name":"Claude"`, `"client_name":["Claude"]`, 1)), false},
		{"redirect not a string", resp(200, "application/json", strings.Replace(good, `"https://claude.com/cb"`, `{"uri":"https://claude.com/cb"}`, 1)), false},
		{"no authorization_code", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"grant_types":["refresh_token","client_credentials"],"client_name"`, 1)), false},
		{"extra grant types ignored", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"client_name"`, 1)), true},
		{"grant types not a list", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"grant_types":"authorization_code","client_name"`, 1)), false},
		{"null auth method", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"token_endpoint_auth_method":null,"client_name"`, 1)), false},
		{"names match exactly", resp(200, "application/json", strings.Replace(good, `"redirect_uris"`, `"Redirect_URIs"`, 1)), false},
		{"other names ignored", resp(200, "application/json", strings.Replace(good, `"client_name"`, `"Client_Secret":"s","client_name"`, 1)), true},
		{"not an object", resp(200, "application/json", `["https://claude.ai/meta"]`), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := New(cimdConfig(t), &memCache{m: map[string][]byte{}}, rt(func(*http.Request) *http.Response { return c.res }))
			doc, err := f.Get(context.Background(), "https://claude.ai/meta")
			if c.ok && (err != nil || doc.ClientName != "Claude") {
				t.Errorf("refused: %v", err)
			}
			if !c.ok && err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestCaching(t *testing.T) {
	hits := 0
	f := New(cimdConfig(t), &memCache{m: map[string][]byte{}}, rt(func(*http.Request) *http.Response {
		hits++
		return resp(200, "application/json", good, "Cache-Control", "max-age=60")
	}))
	for range 3 {
		if _, err := f.Get(context.Background(), "https://claude.ai/meta"); err != nil {
			t.Fatal(err)
		}
	}
	if hits != 1 {
		t.Errorf("fetched %d times", hits)
	}
	// Failures are negatively cached too, so a bad client_id can't be used to hammer a host.
	misses := 0
	f = New(cimdConfig(t), &memCache{m: map[string][]byte{}}, rt(func(*http.Request) *http.Response {
		misses++
		return resp(500, "application/json", "")
	}))
	f.Get(context.Background(), "https://claude.ai/meta")
	f.Get(context.Background(), "https://claude.ai/meta")
	if misses != 1 {
		t.Errorf("failure fetched %d times", misses)
	}
}

func TestGuardAddress(t *testing.T) {
	blocked := []string{"127.0.0.1:443", "10.0.0.5:443", "172.16.0.1:443", "192.168.1.1:443", "169.254.169.254:443",
		"100.64.0.1:443", "0.0.0.0:443", "[::1]:443", "[fc00::1]:443", "[fe80::1]:443", "[::ffff:127.0.0.1]:443", "[64:ff9b::a00:1]:443"}
	for _, a := range blocked {
		if err := GuardAddress("tcp", a, nil); err == nil {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		if err := GuardAddress("tcp", a, nil); err != nil {
			t.Errorf("%s blocked: %v", a, err)
		}
	}
	if IsPublic(netip.MustParseAddr("8.8.8.8")) != true {
		t.Error("8.8.8.8 not public")
	}
}

// The guarded transport refuses to connect to a loopback server even when asked directly
// (DNS rebinding resolves a public name to such an address at connect time).
func TestGuardedTransportRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("secret")) }))
	defer srv.Close()
	c := &http.Client{Transport: GuardedTransport(2 * time.Second)}
	_, err := c.Get(srv.URL)
	var op *net.OpError
	if err == nil || !(errors.As(err, &op) || strings.Contains(err.Error(), "not allowed") || strings.Contains(err.Error(), "refus")) {
		t.Errorf("connected to loopback: %v", err)
	}
}

// A document may name a back-channel logout URI (OpenID Connect Back-Channel Logout 1.0)
// on the client_id's own host only.
func TestBackchannelLogoutURI(t *testing.T) {
	with := func(extra string) string { return strings.Replace(good, `"client_name"`, extra+`,"client_name"`, 1) }
	for name, c := range map[string]struct {
		doc string
		ok  bool
	}{
		"own host":       {with(`"backchannel_logout_uri":"https://claude.ai/logout","backchannel_logout_session_required":true`), true},
		"other host":     {with(`"backchannel_logout_uri":"https://claude.com/logout"`), false},
		"http":           {with(`"backchannel_logout_uri":"http://claude.ai/logout"`), false},
		"port":           {with(`"backchannel_logout_uri":"https://claude.ai:8443/logout"`), false},
		"not a string":   {with(`"backchannel_logout_uri":1`), false},
		"not a boolean":  {with(`"backchannel_logout_session_required":"yes"`), false},
		"userinfo":       {with(`"backchannel_logout_uri":"https://u@claude.ai/logout"`), false},
		"without logout": {good, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := New(cimdConfig(t), &memCache{m: map[string][]byte{}}, rt(func(*http.Request) *http.Response { return resp(200, "application/json", c.doc) }))
			doc, err := f.Get(context.Background(), "https://claude.ai/meta")
			if c.ok != (err == nil) {
				t.Fatalf("ok %v, err %v", c.ok, err)
			}
			if name == "own host" && (doc.BackchannelLogoutURI != "https://claude.ai/logout" || !doc.BackchannelLogoutSessionRequired) {
				t.Errorf("document %+v", doc)
			}
		})
	}
}
