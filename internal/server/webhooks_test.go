package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/webhooks"
)

// testWebhookSecret is a signing secret for tests only: whsec_ and the base64 of a fixed
// phrase, built here so that it never looks like a live key.
var testWebhookSecret = "whsec_" + base64.StdEncoding.EncodeToString([]byte("gatehouse test webhook signing key"))

// receiver is a webhook endpoint: it records what it is sent and answers with the statuses
// queued in answers (then 204).
type receiver struct {
	srv     *httptest.Server
	mu      sync.Mutex
	got     []received
	answers []int
	// redirect, if set, is where a 302 answer points.
	redirect string
}

type received struct {
	ID, Timestamp, Signature, UserAgent string
	Body                                []byte
}

func newReceiver(t *testing.T) *receiver {
	rc := &receiver{}
	rc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		defer rc.mu.Unlock()
		rc.got = append(rc.got, received{r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), r.Header.Get("webhook-signature"), r.UserAgent(), body})
		status := http.StatusNoContent
		if len(rc.answers) > 0 {
			status, rc.answers = rc.answers[0], rc.answers[1:]
		}
		if status == http.StatusFound {
			w.Header().Set("Location", rc.redirect)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *receiver) calls() []received {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]received(nil), rc.got...)
}

func webhookYAML(url, events string, extra string) string {
	return "webhooks:\n  - id: crm\n    url: " + url + "\n    secret: " + testWebhookSecret + "\n    events: " + events + "\n" + extra
}

// deliverWebhooks runs one round of the worker.
func (e *env) deliverWebhooks() int {
	e.t.Helper()
	n, err := e.gh.webhookRound(e.ctx())
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) webhookDeliveries(status string) []*store.WebhookDelivery {
	e.t.Helper()
	list, err := e.store.WebhookDeliveries(e.ctx(), store.WebhookFilter{WebhookID: "crm", Status: status, Limit: 100, Payload: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

func verifyReceived(t *testing.T, r received) webhooks.Envelope {
	t.Helper()
	key, _ := config.ParseWebhookSecret(testWebhookSecret)
	if err := webhooks.Verify(key, r.ID, r.Timestamp, r.Signature, r.Body, time.Now()); err != nil {
		t.Fatalf("signature: %v (%+v)", err, r)
	}
	var env webhooks.Envelope
	if err := json.Unmarshal(r.Body, &env); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestWebhookSignedDelivery(t *testing.T) {
	rc := newReceiver(t)
	e := newEnv(t, webhookYAML(rc.srv.URL+"/hooks", "[user.created, login.succeeded]", ""))
	b := e.browser()
	sub := idtClaims(t, b.loginTokens(webReq()).IDToken).Subject
	// The upstream sign-in created the user, then signed them in: two events, two
	// messages; grant.created isn't subscribed to.
	if n := e.deliverWebhooks(); n != 2 {
		t.Fatalf("delivered %d", n)
	}
	got := rc.calls()
	if len(got) != 2 {
		t.Fatalf("received %d", len(got))
	}
	types := map[string]webhooks.Envelope{}
	for _, r := range got {
		env := verifyReceived(t, r)
		types[env.Type] = env
		if !strings.HasPrefix(r.ID, "msg_") || r.UserAgent != webhookUserAgent {
			t.Errorf("headers %+v", r)
		}
	}
	created, ok := types["user.created"]
	if !ok || created.Data.UserID != sub || created.Data.AuditEvent != "user_created" || created.Data.Realm != "default" || !strings.HasPrefix(created.Data.ID, "evt_") {
		t.Fatalf("user.created %+v", created)
	}
	if _, err := time.Parse(time.RFC3339, created.Timestamp); err != nil {
		t.Errorf("timestamp %q", created.Timestamp)
	}
	// No personal data without include_pii.
	for _, r := range got {
		if strings.Contains(string(r.Body), "@example.com") || strings.Contains(string(r.Body), "127.0.0.1") {
			t.Errorf("personal data sent: %s", r.Body)
		}
	}
	if login := types["login.succeeded"]; login.Data.ClientID != "web" {
		t.Errorf("login.succeeded %+v", login)
	}
	for _, d := range e.webhookDeliveries("") {
		if d.Status != store.WebhookDelivered || d.Attempts != 1 || d.LastStatus != 204 || d.DeliveredAt == 0 {
			t.Errorf("delivery %+v", d)
		}
	}
	if e.deliverWebhooks() != 0 {
		t.Error("delivered again")
	}
}

func TestWebhookPII(t *testing.T) {
	rc := newReceiver(t)
	e := newEnv(t, webhookYAML(rc.srv.URL, "['*']", "    include_pii: true\n"))
	e.browser().loginTokens(webReq())
	e.deliverWebhooks()
	found := false
	for _, r := range rc.calls() {
		env := verifyReceived(t, r)
		if env.Type == "user.created" {
			found = true
			if env.Data.User == nil || env.Data.User.Email == "" || env.Data.IP == "" {
				t.Errorf("no personal data with include_pii: %s", r.Body)
			}
		}
	}
	if !found {
		t.Fatal("no user.created")
	}
}

func TestWebhookRetriesWithTheSameID(t *testing.T) {
	rc := newReceiver(t)
	rc.answers = []int{500, 429}
	e := newEnv(t, webhookYAML(rc.srv.URL, "[user.disabled]", ""))
	uid := e.mustUser(t)
	e.mustAdmin(204, "POST", "/users/"+uid+"/disable", nil)
	for i := 0; i < 3; i++ {
		if n := e.deliverWebhooks(); n != 1 {
			t.Fatalf("attempt %d: claimed %d", i+1, n)
		}
		list := e.webhookDeliveries("")
		if len(list) != 1 {
			t.Fatalf("deliveries %d", len(list))
		}
		d := list[0]
		if i < 2 {
			if d.Status != store.WebhookPending || d.NextAt <= time.Now().Unix() || d.LastStatus == 0 || d.LastError == "" {
				t.Fatalf("after a failure: %+v", d)
			}
			// Not due yet; make it due.
			if e.deliverWebhooks() != 0 {
				t.Fatal("retried before its time")
			}
			e.store.DB().Exec("UPDATE webhook_deliveries SET next_at = 0")
		} else if d.Status != store.WebhookDelivered || d.Attempts != 3 {
			t.Fatalf("after the retries: %+v", d)
		}
	}
	got := rc.calls()
	if len(got) != 3 || got[0].ID != got[1].ID || got[1].ID != got[2].ID {
		t.Fatalf("message IDs differ across attempts: %+v", got)
	}
	for _, r := range got {
		if env := verifyReceived(t, r); env.Type != "user.disabled" || env.Data.UserID != uid {
			t.Errorf("event %+v", env)
		}
	}
}

func TestWebhookGivenUpAndRedelivered(t *testing.T) {
	rc := newReceiver(t)
	rc.answers = []int{503}
	e := newEnv(t, webhookYAML(rc.srv.URL, "[user.enabled]", "    retry_for: 1m\n"))
	uid := e.mustUser(t)
	e.mustAdmin(204, "POST", "/users/"+uid+"/enable", nil)
	// Past its retry window, a failure gives the delivery up.
	e.store.DB().Exec("UPDATE webhook_deliveries SET expires_at = 1")
	e.deliverWebhooks()
	failed := e.webhookDeliveries(store.WebhookFailed)
	if len(failed) != 1 || failed[0].LastStatus != 503 {
		t.Fatalf("failed %+v", failed)
	}
	var list struct {
		Webhooks []WebhookInfo `json:"webhooks"`
	}
	e.mustAdmin(200, "GET", "/webhooks", nil).into(&list)
	if len(list.Webhooks) != 1 || list.Webhooks[0].ID != "crm" || list.Webhooks[0].Failed != 1 || strings.Contains(e.mustAdmin(200, "GET", "/webhooks", nil).String(), "whsec_") {
		t.Fatalf("webhooks %+v", list)
	}
	var log struct {
		Deliveries []*store.WebhookDelivery `json:"deliveries"`
	}
	e.mustAdmin(200, "GET", "/webhooks/crm/deliveries?status=failed", nil).into(&log)
	if len(log.Deliveries) != 1 || log.Deliveries[0].Payload != nil {
		t.Fatalf("deliveries %+v", log)
	}
	id := log.Deliveries[0].ID
	e.mustAdmin(404, "POST", "/webhooks/other/deliveries/1/redeliver", nil)
	e.mustAdmin(404, "POST", "/webhooks/crm/deliveries/999999/redeliver", nil)
	e.mustAdmin(404, "GET", "/webhooks/other/deliveries", nil)
	e.mustAdmin(400, "GET", "/webhooks/crm/deliveries?status=odd", nil)
	e.mustAdmin(204, "POST", "/webhooks/crm/deliveries/"+jsonInt(id)+"/redeliver", nil)
	if e.deliverWebhooks() != 1 {
		t.Fatal("not redelivered")
	}
	got := rc.calls()
	if len(got) != 2 || got[0].ID != got[1].ID {
		t.Fatalf("redelivery %+v", got)
	}
	if d := e.webhookDeliveries(""); d[0].Status != store.WebhookDelivered || d[0].Attempts != 1 {
		t.Fatalf("after redelivery %+v", d[0])
	}
	// A test message.
	var test struct {
		MsgID string `json:"msg_id"`
	}
	e.mustAdmin(202, "POST", "/webhooks/crm/test", nil).into(&test)
	e.deliverWebhooks()
	got = rc.calls()
	if last := got[len(got)-1]; last.ID != test.MsgID || verifyReceived(t, last).Type != webhooks.TestEvent {
		t.Fatalf("test message %+v", last)
	}
}

func TestWebhookRedirectNotFollowed(t *testing.T) {
	elsewhere := newReceiver(t)
	rc := newReceiver(t)
	rc.redirect = elsewhere.srv.URL
	rc.answers = []int{http.StatusFound}
	e := newEnv(t, webhookYAML(rc.srv.URL, "[user.disabled]", ""))
	e.mustAdmin(204, "POST", "/users/"+e.mustUser(t)+"/disable", nil)
	e.deliverWebhooks()
	if len(elsewhere.calls()) != 0 {
		t.Fatal("followed the redirect")
	}
	if d := e.webhookDeliveries(""); d[0].Status != store.WebhookPending || d[0].LastStatus != http.StatusFound {
		t.Fatalf("delivery %+v", d[0])
	}
}

// An event is queued in the same transaction as its audit row, by the CLI too (a store
// with the router), and only for the webhooks that want it.
func TestWebhookRouting(t *testing.T) {
	rc := newReceiver(t)
	e := newEnv(t, "webhooks:\n"+
		"  - {id: crm, url: "+rc.srv.URL+", secret: "+testWebhookSecret+", events: [grant.revoked]}\n"+
		"  - {id: all, url: "+rc.srv.URL+", secret: "+testWebhookSecret+", events: ['*']}\n")
	st := e.store.WithEvents(webhooks.NewRouter(e.cfg))
	st.Audit(e.ctx(), &store.AuditEvent{Event: "grant_revoked", GrantID: "g1", Detail: map[string]any{"by": "cli"}})
	st.Audit(e.ctx(), &store.AuditEvent{Event: "token_refreshed"}) // no event type
	st.Audit(e.ctx(), &store.AuditEvent{Event: "login_failed"})
	all, _ := e.store.WebhookDeliveries(e.ctx(), store.WebhookFilter{Limit: 100})
	byHook := map[string][]string{}
	for _, d := range all {
		byHook[d.WebhookID] = append(byHook[d.WebhookID], d.EventType)
	}
	if strings.Join(byHook["crm"], ",") != "grant.revoked" || strings.Join(byHook["all"], ",") != "login.failed,grant.revoked" {
		t.Fatalf("routed %v", byHook)
	}
}

func TestWebhookConfig(t *testing.T) {
	base := "issuer: https://id.example.com\nwebhooks:\n  - "
	for name, c := range map[string]string{
		"no secret":     "{id: a, url: https://h.example.com, events: ['*']}",
		"bad secret":    "{id: a, url: https://h.example.com, secret: plain, events: ['*']}",
		"short secret":  "{id: a, url: https://h.example.com, secret: whsec_c2hvcnQ=, events: ['*']}",
		"no events":     "{id: a, url: https://h.example.com, secret: " + testWebhookSecret + "}",
		"unknown event": "{id: a, url: https://h.example.com, secret: " + testWebhookSecret + ", events: [user.exploded]}",
		"plain http":    "{id: a, url: http://h.example.com, secret: " + testWebhookSecret + ", events: ['*']}",
		"credentials":   "{id: a, url: https://u:p@h.example.com, secret: " + testWebhookSecret + ", events: ['*']}",
		"bad id":        "{id: A!, url: https://h.example.com, secret: " + testWebhookSecret + ", events: ['*']}",
		"timeout":       "{id: a, url: https://h.example.com, secret: " + testWebhookSecret + ", events: ['*'], timeout: 1m}",
	} {
		if _, err := config.Parse([]byte(base+c+"\n"), t.TempDir()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := config.Parse([]byte(base+"{id: a, url: https://h.example.com/x, secret: "+testWebhookSecret+", previous_secret: "+testWebhookSecret+", events: [user.created]}\n"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Webhook("a")
	if len(h.Keys()) != 2 || !h.Wants("user.created") || h.Wants("user.deleted") || h.Timeout.D() != 10*time.Second || h.RetryFor.D() != 24*time.Hour {
		t.Fatalf("webhook %+v", h)
	}
}

func TestWebhookRetryDelay(t *testing.T) {
	for attempts, want := range map[int]time.Duration{1: 5 * time.Second, 2: 10 * time.Second, 5: 80 * time.Second, 30: time.Hour} {
		for range 20 {
			d := webhookRetryDelay(attempts)
			if d < want*8/10 || d > want*12/10 {
				t.Errorf("attempt %d: %s, want about %s", attempts, d, want)
			}
		}
	}
}

func jsonInt(n int64) string { b, _ := json.Marshal(n); return string(b) }

// mustUser makes a user and returns its ID.
func (e *env) mustUser(t *testing.T) string {
	t.Helper()
	u, err := e.store.LoginIdentity(e.ctx(), &store.Profile{Upstream: "test", Subject: store.NewID(), Email: store.NewID() + "@example.com", EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}
