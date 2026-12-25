package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/store"
)

// syncBuffer is a log destination tests read while the server writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func captureLog(e *env) *syncBuffer {
	buf := &syncBuffer{}
	e.gh.log = slog.New(slog.NewJSONHandler(buf, nil))
	return buf
}

func refusals(t *testing.T, e *env) []*store.AuditEvent {
	t.Helper()
	evs, err := e.store.AuditEvents(e.ctx(), "sign_in_refused", 1000)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// Each way /authorize turns a request down on its error page is logged and audited with
// the real reason; the page itself says only the error code.
func TestRefusedSignInsRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "dcr: {enabled: true, redirect_hosts: [claude.ai]}\n")
	logs := captureLog(e)
	// A metadata document that asks for the implicit flow.
	e.cimd.mu.Lock()
	e.cimd.docs[claudeWebCIMD] = `{"client_id":"` + claudeWebCIMD + `","client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],
		"response_types":["token"],"token_endpoint_auth_method":"none"}`
	e.cimd.mu.Unlock()

	cases := []struct {
		name, clientID, redirect, code, reason string
	}{
		{"unknown registered client", "dcr_gone", "https://claude.ai/cb", "invalid_client", "no registered client has this ID"},
		{"metadata document refused", claudeWebCIMD, "https://claude.ai/api/mcp/auth_callback", "invalid_client", "client metadata document refused: response_types must be"},
		{"metadata host not allowed", "https://evil.example.com/client", "https://evil.example.com/cb", "invalid_client", `client metadata document refused: client_id host "evil.example.com" is not allowlisted`},
		{"redirect not registered", "web", "https://evil.example.com/cb?token=s3cret#frag", "invalid_redirect_uri", "redirect_uri is not one the client registered: https://evil.example.com/cb"},
		{"no redirect", "web", "", "invalid_redirect_uri", "redirect_uri is missing"},
	}
	for _, tc := range cases {
		before := len(refusals(t, e))
		u := e.browser().follow(e.authorizeURL(&authReq{clientID: tc.clientID, redirect: tc.redirect}))
		if u.Path != "/ui/error" || u.Query().Get("code") != tc.code {
			t.Errorf("%s: landed on %s", tc.name, u)
			continue
		}
		if strings.Contains(u.String(), "grant") || strings.Contains(u.String(), "registered") {
			t.Errorf("%s: the page shows the reason: %s", tc.name, u)
		}
		evs := refusals(t, e)
		if len(evs) != before+1 {
			t.Errorf("%s: %d refusals audited, want %d", tc.name, len(evs), before+1)
			continue
		}
		ev := evs[0] // newest first
		reason, _ := ev.Detail["reason"].(string)
		if ev.ClientID != tc.clientID || ev.Detail["error"] != tc.code || !strings.Contains(reason, tc.reason) || ev.IP == "" || ev.Detail["path"] != "/authorize" {
			t.Errorf("%s: audit %+v %v", tc.name, ev, ev.Detail)
		}
		if strings.Contains(reason, "s3cret") || strings.Contains(reason, "frag") {
			t.Errorf("%s: the redirect's query or fragment was recorded: %s", tc.name, reason)
		}
		quoted, _ := json.Marshal(tc.reason) // as the JSON log writes it
		if !strings.Contains(logs.String(), `"msg":"sign-in refused"`) || !strings.Contains(logs.String(), string(quoted[1:len(quoted)-1])) {
			t.Errorf("%s: not logged:\n%s", tc.name, logs.String())
		}
	}
	// A request with no client_id at all.
	if u := e.browser().follow(e.issuer + "/authorize?response_type=code"); u.Query().Get("code") != "invalid_request" {
		t.Errorf("no client_id: %s", u)
	}
	if ev := refusals(t, e)[0]; ev.Detail["reason"] != "client_id is missing or given more than once" {
		t.Errorf("no client_id: %v", ev.Detail)
	}
}

// A refusal for someone already signed in names them.
func TestRefusedSignInNamesTheUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	tok := b.loginTokens(&authReq{clientID: "web", redirect: webRedirect, scope: "openid"})
	sub := idtClaims(t, tok.IDToken).Subject
	b.follow(e.authorizeURL(&authReq{clientID: "nobody", redirect: webRedirect}))
	evs := refusals(t, e)
	if len(evs) != 1 || evs[0].UserID != sub || evs[0].ClientID != "nobody" {
		t.Fatalf("audit %+v", evs)
	}
	if r, _ := evs[0].Detail["reason"].(string); !strings.Contains(r, "not a configured client") {
		t.Errorf("reason %q", r)
	}
}

// Made-up client_ids can't flood the audit log: per network, then in all.
func TestRefusedSignInsLimited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	logs := captureLog(e)
	b := e.browser()
	for i := range refusalsPerNetwork + 5 {
		if u := b.follow(e.authorizeURL(&authReq{clientID: "made-up-" + string(rune('a'+i)), redirect: webRedirect})); u.Query().Get("code") != "invalid_client" {
			t.Fatalf("request %d: %s", i, u)
		}
	}
	if n := len(refusals(t, e)); n != refusalsPerNetwork {
		t.Errorf("%d refusals audited from one network, want %d", n, refusalsPerNetwork)
	}
	if strings.Count(logs.String(), "faster than they are recorded") != 1 {
		t.Errorf("want one warning about the refusals not recorded:\n%s", logs.String())
	}

	// The limit across networks, with a small one to test.
	e2 := newEnv(t)
	e2.gh.refusals = refusalLimits{network: limits.NewLimiter(1000), all: limits.NewLimiter(3)}
	for i := range 6 {
		e2.browser().follow(e2.authorizeURL(&authReq{clientID: "x" + string(rune('a'+i)), redirect: webRedirect}))
	}
	if n := len(refusals(t, e2)); n != 3 {
		t.Errorf("%d refusals audited past the overall limit, want 3", n)
	}
}

func TestURIForLog(t *testing.T) {
	for in, want := range map[string]string{
		"https://app.example.com/cb?code=x&state=y#f": "https://app.example.com/cb",
		"https://user:pw@app.example.com/cb":          "https://app.example.com/cb",
		"not a url":                                   "not a url",
		"com.example.app:/cb?x=1":                     "com.example.app:/cb",
	} {
		if got := uriForLog(in); got != want {
			t.Errorf("uriForLog(%q) = %q, want %q", in, got, want)
		}
	}
}
