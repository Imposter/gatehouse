package server

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/Imposter/gatehouse/internal/metrics"
	"github.com/Imposter/gatehouse/internal/store"
)

// ---- metrics, readiness --------------------------------------------------------------------

// audited is what follows an audit event besides the row (and its webhook messages): the
// webhook worker is woken, and sign-in and MFA metrics are counted, so that every audited
// action is observed in one place.
func (s *Server) audited(e *store.AuditEvent) {
	if len(s.cfg.Webhooks) > 0 {
		s.webhookWorker.poke()
	}
	if s.metrics == nil {
		return
	}
	realm := s.Realm()
	detail := func(k string) string {
		v, _ := e.Detail[k].(string)
		return v
	}
	switch e.Event {
	case "login":
		method := s.methodLabel(detail("method"))
		s.metrics.SignIn(realm, method, "success")
		if f := secondFactorOf(method, strings.Fields(detail("amr"))); f != "" {
			s.metrics.MFA(realm, f, "success")
		}
	case "login_failed":
		method := s.methodLabel(detail("method"))
		if detail("reason") == "second_factor" {
			s.metrics.MFA(realm, method, "failure")
			method = "second_factor"
		}
		s.metrics.SignIn(realm, method, "failure")
	case "login_denied":
		s.metrics.SignIn(realm, "any", "denied")
	case "mfa_added":
		m := detail("method")
		if m != "sms" {
			m = "totp"
		}
		s.metrics.Enrolled(realm, m)
	case "passkey_added":
		s.metrics.Enrolled(realm, "passkey")
	case "step_up":
		s.metrics.StepUp(realm)
	case "terms_accepted":
		s.metrics.TermsAccepted(realm)
	}
}

// secondFactorOf is the second factor a sign-in by method used, from its amr (factorAMR),
// or "" for a sign-in without one. A passkey alone counts as one factor here: it is the
// sign-in method, not a second step.
func secondFactorOf(method string, amr []string) string {
	if !slices.Contains(amr, "mfa") || method == "passkey" {
		return ""
	}
	switch {
	case slices.Contains(amr, "sms"):
		return "sms"
	case slices.Contains(amr, "hwk"):
		return "passkey"
	case slices.Contains(amr, "otp") && slices.Contains(amr, "email") && method != "email":
		return "email"
	case slices.Contains(amr, "otp"):
		return "totp"
	}
	return "recovery"
}

// methodLabel bounds a sign-in method label: the built-in methods and configured providers
// are themselves, anything else (a value from a request) is "other".
func (s *Server) methodLabel(m string) string {
	switch m {
	case "local", "passkey", "totp", "recovery", "sms", "email", "email_code", "magic_link":
		return m
	}
	if m != "" && s.cfg.Upstream(m) != nil {
		return m
	}
	return "other"
}

// clientLabel bounds a client label: configured clients are themselves; metadata-document
// and registered clients, whose IDs anyone can mint, are "dynamic".
func (s *Server) clientLabel(id string) string {
	if id == "" {
		return "none"
	}
	if s.cfg.Client(id) != nil {
		return id
	}
	return "dynamic"
}

// statusRecorder remembers the status a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusRecorder) code() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

// routeSlot carries the matched route pattern out of the mux to Instrument: the request the
// route's handler gets is a copy, so its Pattern isn't seen outside.
type routeSlot struct{ pattern string }

type routeKey struct{}

// noteRoute records the pattern a request matched, if it is being instrumented.
func noteRoute(r *http.Request) {
	if slot, ok := r.Context().Value(routeKey{}).(*routeSlot); ok {
		_, path, found := strings.Cut(r.Pattern, " ")
		if !found {
			path = r.Pattern
		}
		slot.pattern = path
	}
}

// Instrument counts h's requests and their latency in m, by the route pattern each
// matched (never the raw path, so the labels stay few).
func Instrument(h http.Handler, m *metrics.Metrics) http.Handler {
	if m == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		slot := &routeSlot{}
		rec := &statusRecorder{ResponseWriter: w}
		h.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), routeKey{}, slot)))
		m.HTTP(slot.pattern, r.Method, rec.code(), time.Since(start))
	})
}

// readiness is the answer of /readyz.
type readiness struct {
	Status string          `json:"status"` // ok or unavailable
	Checks readinessChecks `json:"checks"`
}

type readinessChecks struct {
	Database   string `json:"database"`
	Migrations string `json:"migrations"`
	Redis      string `json:"redis,omitempty"`
}

// Ready checks what serving needs: the database answers, its schema is this build's, and
// Redis (when configured) answers.
func (s *Server) Ready(ctx context.Context) (readiness, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out := readiness{Status: "ok", Checks: readinessChecks{Database: "ok", Migrations: "ok"}}
	ok := true
	fail := func(c *string, v string) { *c, ok = v, false }
	if err := s.store.Ping(ctx); err != nil {
		fail(&out.Checks.Database, "unreachable")
		fail(&out.Checks.Migrations, "unknown")
	} else if cur, err := s.store.MigrationsCurrent(ctx); err != nil {
		fail(&out.Checks.Migrations, "unknown")
	} else if !cur {
		fail(&out.Checks.Migrations, "pending")
	}
	if s.shared != nil {
		out.Checks.Redis = "ok"
		if err := s.shared.ping(ctx); err != nil {
			fail(&out.Checks.Redis, "unreachable")
		}
	}
	if !ok {
		out.Status = "unavailable"
	}
	return out, ok
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	out, ok := s.Ready(r.Context())
	status := http.StatusOK
	if !ok {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, out)
}

// ---- collected at scrape time --------------------------------------------------------------

// collector reports, at each scrape, what is read rather than counted: each realm's outbox
// queues (how many wait, and the oldest's age), the database connection pool and whether
// Redis answers.
type collector struct {
	realms               []*Server
	queueDepth, queueAge *prometheus.Desc
	redisUp, databaseUp  *prometheus.Desc
}

// RegisterMetrics adds the realms' scrape-time metrics to m: the queues, the database pool
// (the realms share one) and Redis.
func RegisterMetrics(m *metrics.Metrics, realms ...*Server) {
	if m == nil || len(realms) == 0 {
		return
	}
	m.Register(collectors.NewDBStatsCollector(realms[0].sqlDB(), "gatehouse"))
	m.Register(&collector{
		realms: realms,
		queueDepth: prometheus.NewDesc("gatehouse_outbox_pending", "Messages waiting in an outbox, by realm and queue (mail, backchannel, webhook).",
			[]string{"realm", "queue"}, nil),
		queueAge: prometheus.NewDesc("gatehouse_outbox_oldest_age_seconds", "Age of the oldest message waiting in an outbox (0 when empty), by realm and queue.",
			[]string{"realm", "queue"}, nil),
		redisUp:    prometheus.NewDesc("gatehouse_redis_up", "1 if Redis answered a ping at this scrape, else 0 (absent without Redis).", nil, nil),
		databaseUp: prometheus.NewDesc("gatehouse_database_up", "1 if the database answered at this scrape and its schema is current, else 0.", nil, nil),
	})
}

func (s *Server) sqlDB() *sql.DB {
	db, _ := s.store.DB().DB()
	return db
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.queueDepth
	ch <- c.queueAge
	ch <- c.redisUp
	ch <- c.databaseUp
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	now := time.Now().Unix()
	for _, s := range c.realms {
		for _, q := range []struct {
			name string
			get  func(context.Context) (store.QueueStats, error)
		}{{"mail", s.store.MailQueue}, {"backchannel", s.store.BackchannelQueue}, {"webhook", s.store.WebhookQueue}} {
			st, err := q.get(ctx)
			if err != nil {
				continue
			}
			age := 0.0
			if st.OldestCreated > 0 {
				age = float64(max(0, now-st.OldestCreated))
			}
			ch <- prometheus.MustNewConstMetric(c.queueDepth, prometheus.GaugeValue, float64(st.Pending), s.Realm(), q.name)
			ch <- prometheus.MustNewConstMetric(c.queueAge, prometheus.GaugeValue, age, s.Realm(), q.name)
		}
	}
	first := c.realms[0]
	ready, _ := first.Ready(ctx)
	up := 0.0
	if ready.Checks.Database == "ok" && ready.Checks.Migrations == "ok" {
		up = 1
	}
	ch <- prometheus.MustNewConstMetric(c.databaseUp, prometheus.GaugeValue, up)
	if ready.Checks.Redis != "" {
		v := 0.0
		if ready.Checks.Redis == "ok" {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(c.redisUp, prometheus.GaugeValue, v)
	}
}

// ReadyHandler answers /readyz for the metrics listener.
func (s *Server) ReadyHandler() http.Handler { return http.HandlerFunc(s.handleReady) }

// ReadyHandler answers /readyz for the metrics listener: the realms share the database and
// Redis, so the first realm's readiness is all of theirs.
func (rt *Router) ReadyHandler() http.Handler { return http.HandlerFunc(rt.realms[0].handleReady) }
