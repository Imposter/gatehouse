package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/store"
)

// scrape reads the metrics endpoint's text.
func (e *env) scrape() string {
	e.t.Helper()
	rec := httptest.NewRecorder()
	e.prom.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		e.t.Fatalf("metrics %d", rec.Code)
	}
	return rec.Body.String()
}

func TestMetricsContent(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	tok := b.loginTokens(webReq())
	sub := idtClaims(t, tok.IDToken).Subject
	text := e.scrape()
	for _, want := range []string{
		`gatehouse_build_info{version="test"} 1`,
		`gatehouse_sign_ins_total{method="test",realm="default",result="success"} 1`,
		`gatehouse_token_requests_total{client="web",grant_type="authorization_code",realm="default",result="issued"} 1`,
		`http_server_request_duration_seconds_count{http_request_method="GET",http_response_status_code="303",http_route="/callback/{upstream}"} 1`,
		`http_server_request_duration_seconds_bucket{http_request_method="GET",http_response_status_code="303",http_route="/authorize",le="0.005"}`,
		`gatehouse_outbox_pending{queue="webhook",realm="default"} 0`,
		`gatehouse_outbox_oldest_age_seconds{queue="mail",realm="default"} 0`,
		`gatehouse_database_up 1`,
		`gatehouse_instances_live 0`,
		`gatehouse_instances_config_hashes 0`,
		`db_client_connection_count{db_client_connection_pool_name="gatehouse",db_client_connection_state="idle"}`,
		`db_client_connection_max{db_client_connection_pool_name="gatehouse"}`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s\n%s", want, grepLines(text, "_count{"))
		}
	}
	// No user identifiers, no raw paths.
	for _, leak := range []string{sub, "@example.com", "127.0.0.1", "redis_up"} {
		if strings.Contains(text, leak) {
			t.Errorf("metrics hold %q", leak)
		}
	}
	// A failed token request with a bad code is an error for the client.
	e.redeemCode(webReq(), "not-a-code")
	if !strings.Contains(e.scrape(), `gatehouse_token_requests_total{client="web",grant_type="authorization_code",realm="default",result="error"} 1`) {
		t.Error("no token error")
	}
}

// Requests for any number of paths, methods and clients make a bounded set of series.
func TestMetricsCardinality(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 40; i++ {
		id := store.NewID()
		for _, p := range []string{"/nope/" + id, "/api/v1/interactions/" + id, "/ui/" + id, "/theme/" + id + "/theme.css"} {
			req, _ := http.NewRequest("GET", e.issuer+p, nil)
			if i%2 == 1 {
				req.Method = "BREW" + id[:3]
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
	}
	text := e.scrape()
	series := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "http_server_request_duration_seconds_count{") {
			series++
			if strings.Contains(line, "BREW") || strings.Contains(line, "/nope/") {
				t.Errorf("unbounded label: %s", line)
			}
		}
	}
	if series == 0 || series > 12 {
		t.Fatalf("%d series:\n%s", series, text)
	}
	// Unknown methods are _OTHER (semantic conventions); unmatched requests have no route.
	if !strings.Contains(text, `http_server_request_duration_seconds_count{http_request_method="_OTHER",http_response_status_code="404"}`) ||
		!strings.Contains(text, `http_server_request_duration_seconds_count{http_request_method="GET",http_response_status_code="404"}`) {
		t.Errorf("unmatched routes and unknown methods aren't bucketed:\n%s", grepLines(text, "_count{"))
	}
	// Labels from requests are bucketed too.
	if e.gh.clientLabel("https://app.example.com/client.json") != "dynamic" || e.gh.clientLabel("web") != "web" || e.gh.clientLabel("") != "none" {
		t.Error("client label")
	}
	if e.gh.methodLabel("x-"+store.NewID()) != "other" || e.gh.methodLabel("test") != "test" || e.gh.methodLabel("totp") != "totp" {
		t.Error("method label")
	}
}

func TestReadyz(t *testing.T) {
	e := newEnv(t)
	var ready readiness
	st, out := fetchJSON(t, e.issuer+"/readyz", "")
	out.into(&ready)
	if st != 200 || ready.Status != "ok" || ready.Checks.Database != "ok" || ready.Checks.Migrations != "ok" || ready.Checks.Redis != "" {
		t.Fatalf("readyz %d %+v", st, ready)
	}
	// A migration not applied yet (another instance still migrating): not ready.
	if err := e.store.DB().Exec("DELETE FROM gatehouse_migrations WHERE id = (SELECT MAX(id) FROM gatehouse_migrations WHERE id LIKE '0%')").Error; err != nil {
		t.Fatal(err)
	}
	st, out = fetchJSON(t, e.issuer+"/readyz", "")
	out.into(&ready)
	if st != 503 || ready.Status != "unavailable" || ready.Checks.Migrations != "pending" {
		t.Fatalf("readyz %d %+v", st, ready)
	}
	if !strings.Contains(e.scrape(), "gatehouse_database_up 0") {
		t.Error("database_up isn't 0")
	}
}

func grepLines(text, s string) string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, s) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func TestReadyzRedis(t *testing.T) {
	mr := miniredis.RunT(t)
	e := newEnv(t, "redis: {url: \"redis://"+mr.Addr()+"\"}\n")
	var ready readiness
	st, out := fetchJSON(t, e.issuer+"/readyz", "")
	out.into(&ready)
	if st != 200 || ready.Checks.Redis != "ok" || !strings.Contains(e.scrape(), "gatehouse_redis_up 1") {
		t.Fatalf("readyz %d %+v", st, ready)
	}
	mr.Close()
	st, out = fetchJSON(t, e.issuer+"/readyz", "")
	out.into(&ready)
	if st != 503 || ready.Checks.Redis != "unreachable" || ready.Checks.Database != "ok" {
		t.Fatalf("readyz with redis down %d %+v", st, ready)
	}
	if !strings.Contains(e.scrape(), "gatehouse_redis_up 0") {
		t.Error("redis_up isn't 0")
	}
}

func TestSecondFactorOf(t *testing.T) {
	for _, c := range []struct {
		method, amr, want string
	}{
		{"local", "pwd", ""},
		{"local", "pwd otp mfa", "totp"},
		{"local", "pwd sms mfa", "sms"},
		{"local", "pwd hwk mfa", "passkey"},
		{"local", "pwd otp email mfa", "email"},
		{"local", "pwd mfa", "recovery"},
		{"email", "otp email", ""},
		{"email", "otp email otp mfa", "totp"},
		{"passkey", "hwk user mfa", ""},
		{"test", "fed", ""},
	} {
		if got := secondFactorOf(c.method, strings.Fields(c.amr)); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.method, c.amr, got, c.want)
		}
	}
}

// Every request is a server span named by its route pattern, continuing the caller's trace;
// outbound requests and statements are child spans. No span holds a user identifier, an
// address, a raw path, a query or a header.
func TestTracing(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	tok := b.loginTokens(webReq())
	sub := idtClaims(t, tok.IDToken).Subject
	// A caller's traceparent is continued.
	req, _ := http.NewRequest("GET", e.issuer+"/api/v1/interactions/"+store.NewID()+"?login_hint=bob@example.com", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	req.Header.Set("User-Agent", "agent-for-tests")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	spans := e.spans.Ended()
	byID := map[trace.SpanID]sdktrace.ReadOnlySpan{}
	names := map[string]sdktrace.ReadOnlySpan{}
	for _, s := range spans {
		byID[s.SpanContext().SpanID()] = s
		names[s.Name()] = s
	}
	for _, want := range []string{"GET /authorize", "GET /callback/{upstream}", "POST /token", "GET /api/v1/interactions/{id}"} {
		if names[want] == nil {
			t.Errorf("no span %q", want)
		}
	}
	in := names["GET /api/v1/interactions/{id}"]
	if in == nil || in.SpanContext().TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" || in.Parent().SpanID().String() != "00f067aa0ba902b7" || !in.Parent().IsRemote() {
		t.Fatalf("the caller's trace isn't continued: %+v", in)
	}
	sawUpstream, sawDB := false, false
	for _, s := range spans {
		a := map[attribute.Key]string{}
		for _, kv := range s.Attributes() {
			a[kv.Key] = kv.Value.Emit()
			for _, leak := range []string{sub, "@example.com", "127.0.0.1", "agent-for-tests", "?", "login_hint", tok.AccessToken[:20]} {
				if strings.Contains(kv.Value.Emit(), leak) && !(leak == "127.0.0.1" && kv.Key == "server.address") {
					t.Errorf("span %s: %s holds %q", s.Name(), kv.Key, leak)
				}
			}
		}
		if len(s.Events()) != 0 {
			t.Errorf("span %s has events", s.Name())
		}
		switch s.SpanKind() {
		case trace.SpanKindServer:
			if a["http.route"] != "" && s.Name() != a["http.request.method"]+" "+a["http.route"] {
				t.Errorf("server span %s: %v", s.Name(), a)
			}
		case trace.SpanKindClient:
			parent := byID[s.Parent().SpanID()]
			if a["gatehouse.peer"] == "upstream" && s.Name() == "POST" {
				// The code exchange, in the callback's span. (Discovery and keys are fetched
				// once, and cached, outside any request's trace.)
				sawUpstream = true
				if parent == nil || parent.Name() != "GET /callback/{upstream}" {
					t.Errorf("upstream request outside the callback's span: %v", a)
				}
			}
			if a["db.system.name"] != "" {
				sawDB = true
				if _, ok := a["db.query.text"]; ok {
					t.Errorf("statement recorded by default: %s", s.Name())
				}
			}
		}
	}
	if !sawUpstream || !sawDB {
		t.Errorf("upstream spans %v, database spans %v", sawUpstream, sawDB)
	}
}
