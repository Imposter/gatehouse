// Package telemetry sets up OpenTelemetry for Gatehouse: the meter provider (a Prometheus
// endpoint on the metrics listener, OTLP push to a collector, or both), the tracer provider
// (OTLP, sampled; off by default), and the instrumentation Gatehouse applies itself:
// outbound HTTP client spans, database spans and Redis spans.
//
// Gatehouse instruments its HTTP server and client with its own small middleware rather
// than the contrib otelhttp package, because otelhttp records what an identity server must
// not: the client's address, the user agent, the raw path (with its IDs) and the full URL of
// outbound requests (with their query strings). Spans here carry only the method, the route
// pattern, the scheme, the peer's host name (outbound) and the status.
package telemetry

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel/attribute"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/config"
)

// Propagator carries trace context in and out: W3C traceparent and tracestate.
var Propagator propagation.TextMapPropagator = propagation.TraceContext{}

// Telemetry is what Setup made.
type Telemetry struct {
	// Meters makes the instruments: nil when no metrics go anywhere.
	Meters metric.MeterProvider
	// Tracer makes spans: nil when tracing is off (nothing is then instrumented).
	Tracer trace.TracerProvider
	// Prometheus serves /metrics on the metrics listener: nil without metrics.listen.
	Prometheus http.Handler

	shutdown []func(context.Context) error
}

// Shutdown flushes and stops the exporters.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var errs []error
	for _, f := range t.shutdown {
		errs = append(errs, f(ctx))
	}
	return errors.Join(errs...)
}

// Setup builds the providers cfg asks for: a Prometheus reader with metrics.listen, an OTLP
// metrics reader and an OTLP span exporter with telemetry.
func Setup(ctx context.Context, cfg *config.Config, version string) (*Telemetry, error) {
	tc := &cfg.Telemetry
	t := &Telemetry{}
	res, err := newResource(ctx, tc, version)
	if err != nil {
		return nil, err
	}
	var readers []sdkmetric.Option
	if cfg.Metrics.Enabled() {
		reader, h, err := PrometheusReader()
		if err != nil {
			return nil, err
		}
		readers = append(readers, sdkmetric.WithReader(reader))
		t.Prometheus = h
	}
	if tc.MetricsPushed() {
		exp, err := metricExporter(ctx, &tc.OTLP)
		if err != nil {
			return nil, err
		}
		readers = append(readers, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, sdkmetric.WithInterval(tc.Metrics.ExportInterval.D()))))
	}
	if len(readers) > 0 {
		mp := sdkmetric.NewMeterProvider(append(readers, sdkmetric.WithResource(res))...)
		t.Meters = mp
		t.shutdown = append(t.shutdown, mp.Shutdown)
		if err := runtime.Start(runtime.WithMeterProvider(mp)); err != nil {
			return nil, err
		}
	}
	if tc.TracesEnabled() {
		exp, err := traceExporter(ctx, &tc.OTLP)
		if err != nil {
			return nil, err
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exp), sdktrace.WithResource(res), sdktrace.WithSampler(Sampler(*tc.Traces.SampleRatio)))
		t.Tracer = tp
		t.shutdown = append(t.shutdown, tp.Shutdown)
	}
	return t, nil
}

// PrometheusReader is a metric reader collected at each scrape of the handler: the
// Prometheus text format, from a registry of its own (nothing registered globally).
func PrometheusReader() (sdkmetric.Reader, http.Handler, error) {
	reg := prometheus.NewRegistry()
	exp, err := otelprom.New(otelprom.WithRegisterer(reg), otelprom.WithoutScopeInfo())
	if err != nil {
		return nil, nil, err
	}
	return exp, promhttp.HandlerFor(reg, promhttp.HandlerOpts{}), nil
}

// Sampler keeps ratio of the traces Gatehouse starts. A parent span of Gatehouse's own keeps
// its decision; a parent from outside (a traceparent header from anyone on the internet) is
// continued, but sampled by the ratio, so a caller can't make every request recorded.
func Sampler(ratio float64) sdktrace.Sampler {
	r := sdktrace.TraceIDRatioBased(ratio)
	return sdktrace.ParentBased(r, sdktrace.WithRemoteParentSampled(r), sdktrace.WithRemoteParentNotSampled(r))
}

func newResource(ctx context.Context, tc *config.Telemetry, version string) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{attribute.String("service.name", tc.ServiceName), attribute.String("service.version", version)}
	for k, v := range tc.ResourceAttributes {
		attrs = append(attrs, attribute.String(k, v))
	}
	return resource.New(ctx, resource.WithAttributes(attrs...))
}

// exportTimeout is how long Shutdown may take to flush.
const exportTimeout = 5 * time.Second

// ShutdownTimeout is a context for Shutdown.
func ShutdownTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), exportTimeout)
}
