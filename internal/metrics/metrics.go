// Package metrics holds Gatehouse's Prometheus metrics. A nil *Metrics records nothing, so
// the server calls it whether or not metrics are configured.
//
// Labels are bounded by construction: routes are mux patterns (not paths), statuses and
// methods come from the server itself, client labels are configured client IDs (every
// other client is "dynamic"), and sign-in methods are a fixed set or configured provider
// IDs. No label ever holds a user identifier, an address or anything from a request.
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const namespace = "gatehouse"

// Metrics is one server's metrics, in a registry of its own.
type Metrics struct {
	reg *prometheus.Registry

	httpRequests *prometheus.CounterVec
	httpDuration *prometheus.HistogramVec
	tokens       *prometheus.CounterVec
	signIns      *prometheus.CounterVec
	mfa          *prometheus.CounterVec
	enrollments  *prometheus.CounterVec
	rateLimited  *prometheus.CounterVec
	captcha      *prometheus.CounterVec
	deliveries   *prometheus.CounterVec
	stepUps      *prometheus.CounterVec
	terms        *prometheus.CounterVec
}

// New makes the metrics, with the Go runtime and process collectors and build info.
func New(version string) *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{reg: reg}
	f := func(c prometheus.Collector) { reg.MustRegister(c) }
	f(collectors.NewGoCollector())
	f(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	f(collectors.NewBuildInfoCollector())
	build := prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "build_info",
		Help: "Always 1; the version label is Gatehouse's version.", ConstLabels: prometheus.Labels{"version": version}})
	build.Set(1)
	f(build)

	m.httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "http_requests_total",
		Help: "HTTP requests, by route pattern, method and status."}, []string{"route", "method", "status"})
	m.httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: namespace, Name: "http_request_duration_seconds",
		Help:    "HTTP request latency, by route pattern and method.",
		Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}}, []string{"route", "method"})
	m.tokens = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "token_requests_total",
		Help: "Token endpoint requests, by realm, grant type, client (configured clients by ID, others \"dynamic\") and result (issued or error)."},
		[]string{"realm", "grant_type", "client", "result"})
	m.signIns = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "sign_ins_total",
		Help: "Sign-ins, by realm, method (local, passkey, email, a provider ID, ...) and result (success, failure, denied)."},
		[]string{"realm", "method", "result"})
	m.mfa = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "mfa_verifications_total",
		Help: "Second-factor checks at sign-in, by realm, method (totp, sms, email, passkey, recovery) and result (success, failure)."},
		[]string{"realm", "method", "result"})
	m.enrollments = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "mfa_enrollments_total",
		Help: "Second factors and passkeys added, by realm and method."}, []string{"realm", "method"})
	m.rateLimited = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "rate_limited_total",
		Help: "Requests refused by a rate limit, by realm and limit."}, []string{"realm", "limit"})
	m.captcha = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "captcha_verifications_total",
		Help: "Captcha checks, by realm, flow and result (passed, failed, missing, unavailable)."}, []string{"realm", "flow", "result"})
	m.deliveries = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "outbox_deliveries_total",
		Help: "Delivery attempts from the outboxes, by realm, queue (mail, backchannel, webhook) and result (delivered, retry, failed)."},
		[]string{"realm", "queue", "result"})
	m.stepUps = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "step_ups_total",
		Help: "Sessions sent to sign in again for a stronger authentication level (step-up), by realm."}, []string{"realm"})
	m.terms = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: "terms_accepted_total",
		Help: "Terms of service accepted, by realm."}, []string{"realm"})
	for _, c := range []prometheus.Collector{m.httpRequests, m.httpDuration, m.tokens, m.signIns, m.mfa, m.enrollments, m.rateLimited, m.captcha, m.deliveries, m.stepUps, m.terms} {
		f(c)
	}
	return m
}

// Register adds a collector (queue depths, database pool, Redis).
func (m *Metrics) Register(c prometheus.Collector) {
	if m != nil {
		m.reg.MustRegister(c)
	}
}

// Handler serves the metrics in the Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{Registry: m.reg})
}

// Gatherer is the registry, for tests.
func (m *Metrics) Gatherer() prometheus.Gatherer { return m.reg }

// HTTP records a request: route is the mux pattern it matched, without its method ("" for
// none).
func (m *Metrics) HTTP(route, method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	if route == "" {
		route = "unmatched"
	}
	method = knownMethod(method)
	m.httpRequests.WithLabelValues(route, method, strconv.Itoa(status)).Inc()
	m.httpDuration.WithLabelValues(route, method).Observe(d.Seconds())
}

// Token records a token request's outcome.
func (m *Metrics) Token(realm, grantType, client, result string) {
	if m != nil {
		m.tokens.WithLabelValues(realm, grantType, client, result).Inc()
	}
}

// SignIn records a sign-in's outcome.
func (m *Metrics) SignIn(realm, method, result string) {
	if m != nil {
		m.signIns.WithLabelValues(realm, method, result).Inc()
	}
}

// MFA records a second-factor check.
func (m *Metrics) MFA(realm, method, result string) {
	if m != nil {
		m.mfa.WithLabelValues(realm, method, result).Inc()
	}
}

// Enrolled records a second factor or passkey added.
func (m *Metrics) Enrolled(realm, method string) {
	if m != nil {
		m.enrollments.WithLabelValues(realm, method).Inc()
	}
}

// RateLimited records a request a limit refused.
func (m *Metrics) RateLimited(realm, limit string) {
	if m != nil {
		m.rateLimited.WithLabelValues(realm, limit).Inc()
	}
}

// Captcha records a captcha check.
func (m *Metrics) Captcha(realm, flow, result string) {
	if m != nil {
		m.captcha.WithLabelValues(realm, flow, result).Inc()
	}
}

// Delivery records a delivery attempt from an outbox.
func (m *Metrics) Delivery(realm, queue, result string) {
	if m != nil {
		m.deliveries.WithLabelValues(realm, queue, result).Inc()
	}
}

// StepUp records a session stepped up.
func (m *Metrics) StepUp(realm string) {
	if m != nil {
		m.stepUps.WithLabelValues(realm).Inc()
	}
}

// TermsAccepted records terms of service accepted.
func (m *Metrics) TermsAccepted(realm string) {
	if m != nil {
		m.terms.WithLabelValues(realm).Inc()
	}
}

func knownMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	}
	return "other"
}
