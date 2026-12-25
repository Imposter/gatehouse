package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/metrics"
	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/telemetry"
)

// ---- metrics, readiness --------------------------------------------------------------------

// audited is what follows an audit event besides the row (and its webhook messages): the
// webhook worker is woken, and sign-in and MFA metrics are counted, so that every audited
// action is observed in one place.
func (s *Server) audited(e *store.AuditEvent) {
	if len(s.cfg().Webhooks) > 0 {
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
	case "saml_assertion_issued":
		s.metrics.SAML(realm, "idp", "issued")
	case "saml_request_rejected":
		s.metrics.SAML(realm, "idp", "rejected")
	case "saml_response_rejected":
		s.metrics.SAML(realm, "sp", "rejected")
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
	if m != "" && (s.cfg().Upstream(m) != nil || s.cfg().LDAPProvider(m) != nil) {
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
	if s.cfg().Client(id) != nil {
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

// noteRoute records the pattern a request matched, if it is being instrumented, and names
// the request's span after it.
func noteRoute(r *http.Request) {
	if slot, ok := r.Context().Value(routeKey{}).(*routeSlot); ok {
		_, path, found := strings.Cut(r.Pattern, " ")
		if !found {
			path = r.Pattern
		}
		slot.pattern = path
		if span := trace.SpanFromContext(r.Context()); span.IsRecording() {
			span.SetName(metrics.KnownMethod(r.Method) + " " + path)
			span.SetAttributes(attribute.String("http.route", path))
		}
	}
}

// Instrument records h's requests: their duration in m (http.server.request.duration), by
// the route pattern each matched, and a server span for each in tp, continuing the caller's
// trace (traceparent). Neither holds the raw path, the query, a header, the client's
// address or anything else from the request but its method: the span is named
// "<method> <route>", and holds the method, route, scheme and status.
func Instrument(h http.Handler, m *metrics.Metrics, tp trace.TracerProvider) http.Handler {
	if m == nil && tp == nil {
		return h
	}
	var tracer trace.Tracer
	if tp != nil {
		tracer = tp.Tracer(metrics.Scope)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		slot := &routeSlot{}
		ctx := context.WithValue(r.Context(), routeKey{}, slot)
		var span trace.Span
		method := metrics.KnownMethod(r.Method)
		if tracer != nil {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			ctx = telemetry.Propagator.Extract(ctx, propagation.HeaderCarrier(r.Header))
			ctx, span = tracer.Start(ctx, method, trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(
				attribute.String("http.request.method", method), attribute.String("url.scheme", scheme)))
			defer span.End()
		}
		rec := &statusRecorder{ResponseWriter: w}
		h.ServeHTTP(rec, r.WithContext(ctx))
		code := rec.code()
		if span != nil {
			span.SetAttributes(attribute.Int("http.response.status_code", code))
			if code >= 500 {
				span.SetAttributes(attribute.String("error.type", strconv.Itoa(code)))
				span.SetStatus(codes.Error, "")
			}
		}
		m.HTTP(ctx, slot.pattern, r.Method, code, time.Since(start))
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
		if err := s.shared.Ping(ctx); err != nil {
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

// ---- observed at collection -----------------------------------------------------------------

// RegisterMetrics adds the instruments observed at each collection (a scrape, or an OTLP
// export) to m: each realm's outbox queues (how many wait, and the oldest's age), the
// database connection pool (the realms share one), and whether the database and Redis
// answer. unregister removes them again, for a configuration reload that replaces the
// realms' servers.
func RegisterMetrics(m *metrics.Metrics, realms ...*Server) (unregister func() error, err error) {
	none := func() error { return nil }
	meter := m.Meter()
	if meter == nil || len(realms) == 0 {
		return none, nil
	}
	var errs []error
	gauge := func(name, desc, unit string) metric.Float64ObservableGauge {
		g, err := meter.Float64ObservableGauge(name, metric.WithDescription(desc), metric.WithUnit(unit))
		errs = append(errs, err)
		return g
	}
	counter := func(name, desc, unit string) metric.Float64ObservableCounter {
		c, err := meter.Float64ObservableCounter(name, metric.WithDescription(desc), metric.WithUnit(unit))
		errs = append(errs, err)
		return c
	}
	pending := gauge("gatehouse.outbox.pending", "Messages waiting in an outbox, by realm and queue (mail, backchannel, webhook).", "{message}")
	age := gauge("gatehouse.outbox.oldest_age", "Age of the oldest message waiting in an outbox (0 when empty), by realm and queue.", "s")
	dbUp := gauge("gatehouse.database.up", "1 if the database answered at this collection and its schema is current, else 0.", "")
	redisUp := gauge("gatehouse.redis.up", "1 if Redis answered a ping at this collection, else 0 (absent without Redis).", "")
	live := gauge("gatehouse.instances.live", "Instances sharing the database seen in the last two minutes (every instance reports the same).", "{instance}")
	configs := gauge("gatehouse.instances.config_hashes", "Distinct config files the live instances run: more than 1 means they run different configurations.", "{config}")
	// The database/sql pool, as the semantic conventions' db.client.connection metrics.
	conns := gauge("db.client.connection.count", "Connections in the pool, by state (idle, used).", "{connection}")
	maxConns := gauge("db.client.connection.max", "The most connections the pool opens.", "{connection}")
	waits := counter("db.client.connection.wait_count", "Times a statement waited for a free connection.", "{wait}")
	waited := counter("db.client.connection.wait_time", "Total time statements waited for a free connection.", "s")
	if err := errors.Join(errs...); err != nil {
		return none, err
	}
	pool := metric.WithAttributes(attribute.String("db.client.connection.pool.name", "gatehouse"))
	reg, err := meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		now := time.Now().Unix()
		for _, s := range realms {
			for _, q := range []struct {
				name string
				get  func(context.Context) (store.QueueStats, error)
			}{{"mail", s.store.MailQueue}, {"backchannel", s.store.BackchannelQueue}, {"webhook", s.store.WebhookQueue}} {
				st, err := q.get(ctx)
				if err != nil {
					continue
				}
				oldest := 0.0
				if st.OldestCreated > 0 {
					oldest = float64(max(0, now-st.OldestCreated))
				}
				attrs := metric.WithAttributes(attribute.String("realm", s.Realm()), attribute.String("queue", q.name))
				o.ObserveFloat64(pending, float64(st.Pending), attrs)
				o.ObserveFloat64(age, oldest, attrs)
			}
		}
		first := realms[0]
		if stats, ok := first.store.SQLStats(); ok {
			o.ObserveFloat64(conns, float64(stats.Idle), metric.WithAttributes(attribute.String("db.client.connection.pool.name", "gatehouse"), attribute.String("db.client.connection.state", "idle")))
			o.ObserveFloat64(conns, float64(stats.InUse), metric.WithAttributes(attribute.String("db.client.connection.pool.name", "gatehouse"), attribute.String("db.client.connection.state", "used")))
			o.ObserveFloat64(maxConns, float64(stats.MaxOpenConnections), pool)
			o.ObserveFloat64(waits, float64(stats.WaitCount), pool)
			o.ObserveFloat64(waited, stats.WaitDuration.Seconds(), pool)
		}
		ready, _ := first.Ready(ctx)
		up := 0.0
		if ready.Checks.Database == "ok" && ready.Checks.Migrations == "ok" {
			up = 1
		}
		o.ObserveFloat64(dbUp, up)
		if ready.Checks.Redis != "" {
			v := 0.0
			if ready.Checks.Redis == "ok" {
				v = 1
			}
			o.ObserveFloat64(redisUp, v)
		}
		if list, err := first.liveInstances(ctx); err == nil {
			sum := summarizeInstances(list, "")
			o.ObserveFloat64(live, float64(sum.Live))
			o.ObserveFloat64(configs, float64(len(sum.Configs)))
		}
		return nil
	}, pending, age, dbUp, redisUp, live, configs, conns, maxConns, waits, waited)
	if err != nil {
		return none, err
	}
	return reg.Unregister, nil
}

// ReadyHandler answers /readyz for the metrics listener.
func (s *Server) ReadyHandler() http.Handler { return http.HandlerFunc(s.handleReady) }

// ReadyHandler answers /readyz for the metrics listener: the realms share the database and
// Redis, so the first realm's readiness is all of theirs.
func (rt *Router) ReadyHandler() http.Handler { return http.HandlerFunc(rt.realms[0].handleReady) }
