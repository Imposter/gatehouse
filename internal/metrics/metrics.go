// Package metrics holds Gatehouse's metrics, as OpenTelemetry instruments. Where they go
// (a Prometheus endpoint, an OTLP collector) is the meter provider's business
// (internal/telemetry). A nil *Metrics records nothing, so the server calls it whether or
// not metrics are configured.
//
// Attributes are bounded by construction: routes are mux patterns (not paths), statuses and
// methods come from the server itself, client attributes are configured client IDs (every
// other client is "dynamic"), and sign-in methods are a fixed set or configured provider
// IDs. No attribute ever holds a user identifier, an address or anything from a request.
package metrics

import (
	"context"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Scope is the instrumentation scope of Gatehouse's metrics and spans.
const Scope = "github.com/Imposter/gatehouse"

// Metrics is one server's instruments.
type Metrics struct {
	meter metric.Meter

	httpDuration metric.Float64Histogram
	tokens       metric.Int64Counter
	signIns      metric.Int64Counter
	mfa          metric.Int64Counter
	enrollments  metric.Int64Counter
	rateLimited  metric.Int64Counter
	captcha      metric.Int64Counter
	deliveries   metric.Int64Counter
	stepUps      metric.Int64Counter
	terms        metric.Int64Counter
	directory    metric.Int64Counter
	dirChanges   metric.Int64Counter
	scim         metric.Int64Counter
	saml         metric.Int64Counter
}

// New makes the instruments from mp, and a build_info gauge for version. nil mp: nil.
func New(mp metric.MeterProvider, version string) (*Metrics, error) {
	if mp == nil {
		return nil, nil
	}
	m := &Metrics{meter: mp.Meter(Scope, metric.WithInstrumentationVersion(version))}
	var err error
	counter := func(dst *metric.Int64Counter, name, desc, unit string) {
		if err == nil {
			*dst, err = m.meter.Int64Counter(name, metric.WithDescription(desc), metric.WithUnit(unit))
		}
	}
	// The OpenTelemetry HTTP server metric (semantic conventions), in seconds.
	m.httpDuration, err = m.meter.Float64Histogram("http.server.request.duration",
		metric.WithDescription("Duration of HTTP server requests."), metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10))
	counter(&m.tokens, "gatehouse.token_requests", "Token endpoint requests from authenticated clients, by realm, grant type, client (configured clients by ID, others \"dynamic\") and result (issued or error).", "{request}")
	counter(&m.signIns, "gatehouse.sign_ins", "Sign-ins, by realm, method (local, passkey, email, a provider ID, ...) and result (success, failure, denied).", "{sign_in}")
	counter(&m.mfa, "gatehouse.mfa_verifications", "Second-factor checks at sign-in, by realm, method (totp, sms, email, passkey, recovery) and result (success, failure).", "{check}")
	counter(&m.enrollments, "gatehouse.mfa_enrollments", "Second factors and passkeys added, by realm and method.", "{factor}")
	counter(&m.rateLimited, "gatehouse.rate_limited", "Requests refused by a rate limit, by realm and limit.", "{request}")
	counter(&m.captcha, "gatehouse.captcha_verifications", "Captcha checks, by realm, flow and result (passed, failed, missing, unavailable).", "{check}")
	counter(&m.deliveries, "gatehouse.outbox_deliveries", "Delivery attempts from the outboxes, by realm, queue (mail, backchannel, webhook) and result (delivered, retry, failed).", "{attempt}")
	counter(&m.stepUps, "gatehouse.step_ups", "Sessions sent to sign in again for a stronger authentication level (step-up), by realm.", "{step_up}")
	counter(&m.terms, "gatehouse.terms_accepted", "Terms of service accepted, by realm.", "{acceptance}")
	counter(&m.directory, "gatehouse.directory_operations", "LDAP directory operations, by realm, directory (a configured ID), operation (search, bind, sync) and result (found, not_found, success, failure, error).", "{operation}")
	counter(&m.dirChanges, "gatehouse.directory_changes", "Changes the LDAP directories made to accounts, by realm, directory and change (disabled, enabled, group_added, group_removed).", "{change}")
	counter(&m.scim, "gatehouse.scim_requests", "SCIM provisioning requests, by realm, client (a configured SCIM client ID, or \"none\"), resource (Users, Groups, other), method and status.", "{request}")
	counter(&m.saml, "gatehouse.saml_messages", "SAML messages, by realm, role (idp: Gatehouse as the identity provider; sp: as a SAML upstream's service provider) and result (issued, rejected).", "{message}")
	if err != nil {
		return nil, err
	}
	build, err := m.meter.Int64ObservableGauge("gatehouse.build_info", metric.WithDescription("Always 1; the version attribute is Gatehouse's version."))
	if err != nil {
		return nil, err
	}
	attrs := metric.WithAttributes(attribute.String("version", version))
	_, err = m.meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		o.ObserveInt64(build, 1, attrs)
		return nil
	}, build)
	return m, err
}

// Meter is the meter, for instruments observed at collection (queues, the database pool).
// nil for nil Metrics.
func (m *Metrics) Meter() metric.Meter {
	if m == nil {
		return nil
	}
	return m.meter
}

func add(c metric.Int64Counter, kv ...attribute.KeyValue) {
	c.Add(context.Background(), 1, metric.WithAttributes(kv...))
}

func realmAttr(realm string) attribute.KeyValue { return attribute.String("realm", realm) }

// HTTP records a request: route is the mux pattern it matched, without its method ("" for
// none: the attribute is then left out, as the semantic conventions say).
func (m *Metrics) HTTP(ctx context.Context, route, method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	kv := []attribute.KeyValue{attribute.String("http.request.method", KnownMethod(method)), attribute.Int("http.response.status_code", status)}
	if route != "" {
		kv = append(kv, attribute.String("http.route", route))
	}
	m.httpDuration.Record(ctx, d.Seconds(), metric.WithAttributes(kv...))
}

// Token records a token request's outcome.
func (m *Metrics) Token(realm, grantType, client, result string) {
	if m != nil {
		add(m.tokens, realmAttr(realm), attribute.String("grant_type", grantType), attribute.String("client", client), attribute.String("result", result))
	}
}

// SAML records a SAML message: an assertion issued (role idp), or a message refused.
func (m *Metrics) SAML(realm, role, result string) {
	if m != nil {
		add(m.saml, realmAttr(realm), attribute.String("role", role), attribute.String("result", result))
	}
}

// SignIn records a sign-in's outcome.
func (m *Metrics) SignIn(realm, method, result string) {
	if m != nil {
		add(m.signIns, realmAttr(realm), attribute.String("method", method), attribute.String("result", result))
	}
}

// MFA records a second-factor check.
func (m *Metrics) MFA(realm, method, result string) {
	if m != nil {
		add(m.mfa, realmAttr(realm), attribute.String("method", method), attribute.String("result", result))
	}
}

// Enrolled records a second factor or passkey added.
func (m *Metrics) Enrolled(realm, method string) {
	if m != nil {
		add(m.enrollments, realmAttr(realm), attribute.String("method", method))
	}
}

// RateLimited records a request a limit refused.
func (m *Metrics) RateLimited(realm, limit string) {
	if m != nil {
		add(m.rateLimited, realmAttr(realm), attribute.String("limit", limit))
	}
}

// Captcha records a captcha check.
func (m *Metrics) Captcha(realm, flow, result string) {
	if m != nil {
		add(m.captcha, realmAttr(realm), attribute.String("flow", flow), attribute.String("result", result))
	}
}

// Delivery records a delivery attempt from an outbox.
func (m *Metrics) Delivery(realm, queue, result string) {
	if m != nil {
		add(m.deliveries, realmAttr(realm), attribute.String("queue", queue), attribute.String("result", result))
	}
}

// StepUp records a session stepped up.
func (m *Metrics) StepUp(realm string) {
	if m != nil {
		add(m.stepUps, realmAttr(realm))
	}
}

// TermsAccepted records terms of service accepted.
func (m *Metrics) TermsAccepted(realm string) {
	if m != nil {
		add(m.terms, realmAttr(realm))
	}
}

// Directory records an LDAP directory operation.
func (m *Metrics) Directory(realm, directory, operation, result string) {
	if m != nil {
		add(m.directory, realmAttr(realm), attribute.String("directory", directory), attribute.String("operation", operation), attribute.String("result", result))
	}
}

// DirectoryChange records a change a directory made to an account.
func (m *Metrics) DirectoryChange(realm, directory, change string) {
	if m != nil {
		add(m.dirChanges, realmAttr(realm), attribute.String("directory", directory), attribute.String("change", change))
	}
}

// SCIM records a SCIM request.
func (m *Metrics) SCIM(realm, client, resource, method string, status int) {
	if m != nil {
		add(m.scim, realmAttr(realm), attribute.String("client", client), attribute.String("resource", resource),
			attribute.String("method", KnownMethod(method)), attribute.Int("status", status))
	}
}

// KnownMethod is an HTTP method, or "_OTHER" for one outside the usual set (as the semantic
// conventions say), so that methods can't add series.
func KnownMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	}
	return "_OTHER"
}
