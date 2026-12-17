package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"

	"github.com/Imposter/gatehouse/internal/store"
)

// scrape reads the metrics endpoint's text.
func (e *env) scrape() string {
	e.t.Helper()
	rec := httptest.NewRecorder()
	e.metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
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
		`gatehouse_http_requests_total{method="GET",route="/callback/{upstream}",status="303"} 1`,
		`gatehouse_http_request_duration_seconds_bucket{method="GET",route="/authorize"`,
		`gatehouse_outbox_pending{queue="webhook",realm="default"} 0`,
		`gatehouse_outbox_oldest_age_seconds{queue="mail",realm="default"} 0`,
		`gatehouse_database_up 1`,
		`go_goroutines`,
		`go_sql_open_connections`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s\n%s", want, grepLines(text, "http_requests_total"))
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
		if strings.HasPrefix(line, "gatehouse_http_requests_total{") {
			series++
			if strings.Contains(line, "BREW") || strings.Contains(line, "/nope/") {
				t.Errorf("unbounded label: %s", line)
			}
		}
	}
	if series == 0 || series > 12 {
		t.Fatalf("%d series:\n%s", series, text)
	}
	if !strings.Contains(text, `route="unmatched"`) || !strings.Contains(text, `method="other"`) {
		t.Error("unmatched routes and unknown methods aren't bucketed")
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
