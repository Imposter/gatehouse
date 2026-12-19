package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ---- metrics and telemetry (server-wide) ---------------------------------------------------

// Metrics serves Prometheus metrics (and /healthz, /readyz) on a listener of its own, off
// the public port. Off unless listen is set.
type Metrics struct {
	// Metrics listener: The host:port Prometheus metrics, /healthz and /readyz are served
	// on, apart from the public port. Empty turns it off. Keep it private: it has no
	// authentication.
	Listen string `yaml:"listen" example:"127.0.0.1:9090" docs:"configuration.md#metrics"`
}

// Enabled says whether metrics are served.
func (m *Metrics) Enabled() bool { return m.Listen != "" }

func (c *Config) finishMetrics() error {
	if !c.Metrics.Enabled() {
		return nil
	}
	if c.Metrics.Listen == c.Listen {
		return errors.New("metrics.listen must differ from listen: metrics are served on a listener of their own")
	}
	if !strings.Contains(c.Metrics.Listen, ":") {
		return errors.New("metrics.listen must be host:port (e.g. 127.0.0.1:9090)")
	}
	return nil
}

// OTLP protocols.
const (
	OTLPHTTP = "http/protobuf"
	OTLPGRPC = "grpc"
)

// Telemetry exports metrics and traces with OpenTelemetry (OTLP) to a collector. Metrics are
// pushed when otlp.endpoint is set (unless metrics.enabled is false); traces only with
// traces.enabled.
type Telemetry struct {
	// Service name: The service.name resource attribute sent with everything exported.
	ServiceName string `yaml:"service_name" default:"gatehouse" advanced:"true"`
	// Resource attributes: More resource attributes sent with everything exported, such as
	// deployment.environment.name. Names are lowercase, with dots and underscores.
	//
	// A map: the attributes are the operator's own.
	ResourceAttributes map[string]string `yaml:"resource_attributes" advanced:"true"`
	// OTLP collector: The OpenTelemetry collector metrics and traces are exported to.
	// Nothing is exported until its endpoint is set.
	OTLP OTLP `yaml:"otlp" docs:"configuration.md#telemetry"`
	// Metrics export: Pushing the server's metrics to the collector.
	Metrics TelemetryMetrics `yaml:"metrics"`
	// Tracing: Recording traces and exporting them to the collector.
	Traces TelemetryTraces `yaml:"traces" docs:"observability.md#tracing"`
}

// OTLP is the collector Gatehouse exports to.
type OTLP struct {
	// Collector endpoint: The collector's base URL for http/protobuf (/v1/metrics and
	// /v1/traces are added), or host:port for grpc. Setting it turns export on.
	Endpoint string `yaml:"endpoint" example:"https://otel.example.com:4318"`
	// OTLP protocol: `http/protobuf` or `grpc`.
	Protocol string `yaml:"protocol" default:"http/protobuf" advanced:"true"`
	// Export headers: Headers sent with every export, usually the collector's token.
	//
	// A map: header names are the collector's.
	Headers map[string]string `yaml:"headers"`
	// Headers file: A file of more export headers, one "Name: value" per line, to keep
	// tokens out of the config file. Lines starting with # are comments.
	HeadersFile string `yaml:"headers_file" example:"secrets/otlp-headers"`
	// Export without TLS: Sends without TLS, to an http:// endpoint or plaintext gRPC. Only
	// for a collector on localhost; an http:// endpoint needs it.
	Insecure bool `yaml:"insecure"`
	// Export timeout: How long one export may take.
	Timeout Duration `yaml:"timeout" default:"10s" min:"1s" max:"1m" advanced:"true"`
}

// TelemetryMetrics is the OTLP metrics export.
type TelemetryMetrics struct {
	// Push metrics: Pushes the server's metrics to the collector when otlp.endpoint is set.
	// Set false to send traces only.
	Enabled *bool `yaml:"enabled" default:"true"`
	// Export interval: How often metrics are pushed.
	ExportInterval Duration `yaml:"export_interval" default:"1m" min:"5s" advanced:"true"`
}

// TelemetryTraces is tracing.
type TelemetryTraces struct {
	// Record traces: Records spans and exports them to the collector. Needs otlp.endpoint.
	Enabled bool `yaml:"enabled"`
	// Sample ratio: The share of traces kept, from 0 (none) to 1 (all). Requests that
	// arrive with a traceparent header from outside are sampled by it too.
	//
	// A request with a sampled parent from a Gatehouse span keeps its decision; one from
	// outside is continued but sampled by this ratio, never by its own flag.
	SampleRatio *float64 `yaml:"sample_ratio" default:"0.1" min:"0" max:"1"`
	// Record SQL statements: Adds each database query's SQL text, without its values, to
	// its span.
	DBStatements bool `yaml:"db_statements" advanced:"true"`
}

// MetricsPushed says whether metrics are pushed over OTLP.
func (t *Telemetry) MetricsPushed() bool {
	return t.OTLP.Endpoint != "" && (t.Metrics.Enabled == nil || *t.Metrics.Enabled)
}

// TracesEnabled says whether spans are recorded and exported.
func (t *Telemetry) TracesEnabled() bool { return t.Traces.Enabled && t.OTLP.Endpoint != "" }

var (
	headerNameRe = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]+$`)
	resAttrRe    = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,127}$`)
)

func (c *Config) finishTelemetry(baseDir string) error {
	t := &c.Telemetry
	def(&t.ServiceName, "gatehouse")
	for k := range t.ResourceAttributes {
		if !resAttrRe.MatchString(k) {
			return fmt.Errorf("telemetry.resource_attributes: %q is not an attribute name (lowercase, dots and underscores)", k)
		}
	}
	if t.Traces.SampleRatio == nil {
		r := 0.1
		t.Traces.SampleRatio = &r
	}
	if r := *t.Traces.SampleRatio; r < 0 || r > 1 {
		return errors.New("telemetry.traces.sample_ratio must be between 0 and 1")
	}
	o := &t.OTLP
	if o.Endpoint == "" {
		if t.Traces.Enabled {
			return errors.New("telemetry.traces.enabled needs telemetry.otlp.endpoint")
		}
		if t.Metrics.Enabled != nil && *t.Metrics.Enabled {
			return errors.New("telemetry.metrics.enabled needs telemetry.otlp.endpoint")
		}
		if len(o.Headers) > 0 || o.HeadersFile != "" || o.Protocol != "" {
			return errors.New("telemetry.otlp: set endpoint")
		}
		return nil
	}
	def(&o.Protocol, OTLPHTTP)
	host := ""
	switch o.Protocol {
	case OTLPHTTP:
		u, err := url.Parse(o.Endpoint)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("telemetry.otlp.endpoint must be the collector's http(s) URL, e.g. https://otel.example.com:4318")
		}
		if (u.Scheme == "http") != o.Insecure {
			return errors.New("telemetry.otlp: an http:// endpoint needs insecure: true, and insecure needs an http:// endpoint")
		}
		host = u.Hostname()
	case OTLPGRPC:
		if strings.Contains(o.Endpoint, "://") {
			return errors.New("telemetry.otlp.endpoint is host:port for grpc")
		}
		h, port, err := net.SplitHostPort(o.Endpoint)
		if err != nil || h == "" || port == "" {
			return errors.New("telemetry.otlp.endpoint is host:port for grpc")
		}
		host = h
	default:
		return fmt.Errorf("telemetry.otlp.protocol must be %s or %s", OTLPHTTP, OTLPGRPC)
	}
	if o.Insecure && !IsLoopbackHost(host) {
		return errors.New("telemetry.otlp.insecure is for a collector on localhost only: use TLS")
	}
	if o.HeadersFile != "" {
		path := o.HeadersFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("telemetry.otlp.headers_file: %w", err)
		}
		defer f.Close()
		if o.Headers == nil {
			o.Headers = map[string]string{}
		}
		sc := bufio.NewScanner(f)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				return fmt.Errorf("telemetry.otlp.headers_file: line %d is not \"Name: value\"", n)
			}
			o.Headers[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
		if err := sc.Err(); err != nil {
			return fmt.Errorf("telemetry.otlp.headers_file: %w", err)
		}
	}
	for k, v := range o.Headers {
		if !headerNameRe.MatchString(k) || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("telemetry.otlp.headers: %q is not a valid header", k)
		}
	}
	def(&o.Timeout, Duration(10*time.Second))
	if o.Timeout.D() < time.Second || o.Timeout.D() > time.Minute {
		return errors.New("telemetry.otlp.timeout must be between 1s and 1m")
	}
	def(&t.Metrics.ExportInterval, Duration(time.Minute))
	if t.Metrics.ExportInterval.D() < 5*time.Second {
		return errors.New("telemetry.metrics.export_interval must be at least 5s")
	}
	return nil
}
