package telemetry

import (
	"context"
	"errors"
	"strings"

	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/Imposter/gatehouse/internal/config"
)

// signalURL is the endpoint's URL for a signal (/v1/metrics, /v1/traces).
func signalURL(o *config.OTLP, path string) string {
	return strings.TrimRight(o.Endpoint, "/") + path
}

func metricExporter(ctx context.Context, o *config.OTLP) (sdkmetric.Exporter, error) {
	switch o.Protocol {
	case config.OTLPHTTP:
		opts := []otlpmetrichttp.Option{otlpmetrichttp.WithEndpointURL(signalURL(o, "/v1/metrics")), otlpmetrichttp.WithTimeout(o.Timeout.D()), otlpmetrichttp.WithHeaders(o.Headers)}
		if o.Insecure {
			opts = append(opts, otlpmetrichttp.WithInsecure())
		}
		return otlpmetrichttp.New(ctx, opts...)
	case config.OTLPGRPC:
		return grpcMetricExporter(ctx, o)
	}
	return nil, errors.New("unknown otlp protocol")
}

func traceExporter(ctx context.Context, o *config.OTLP) (sdktrace.SpanExporter, error) {
	switch o.Protocol {
	case config.OTLPHTTP:
		opts := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(signalURL(o, "/v1/traces")), otlptracehttp.WithTimeout(o.Timeout.D()), otlptracehttp.WithHeaders(o.Headers)}
		if o.Insecure {
			opts = append(opts, otlptracehttp.WithInsecure())
		}
		return otlptracehttp.New(ctx, opts...)
	case config.OTLPGRPC:
		return grpcTraceExporter(ctx, o)
	}
	return nil, errors.New("unknown otlp protocol")
}
