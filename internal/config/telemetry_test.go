package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTelemetry(t *testing.T) {
	dir := t.TempDir()
	c, err := Parse([]byte(base), dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Telemetry.MetricsPushed() || c.Telemetry.TracesEnabled() || c.Metrics.Enabled() || c.Telemetry.ServiceName != "gatehouse" {
		t.Fatalf("telemetry on by default: %+v", c.Telemetry)
	}
	os.WriteFile(filepath.Join(dir, "otlp-headers"), []byte("# the collector's token\nAuthorization: Bearer from-file\n\nX-Tenant: ops\n"), 0o600)
	c, err = Parse([]byte(base+`metrics: {listen: "127.0.0.1:9090"}
telemetry:
  service_name: auth
  resource_attributes: {deployment.environment.name: prod}
  otlp: {endpoint: "https://otel.example.com:4318", headers_file: otlp-headers}
  traces: {enabled: true, sample_ratio: 0.25}
`), dir)
	if err != nil {
		t.Fatal(err)
	}
	tc := c.Telemetry
	if !tc.MetricsPushed() || !tc.TracesEnabled() || tc.OTLP.Protocol != OTLPHTTP || tc.OTLP.Timeout.D() != 10*time.Second ||
		tc.Metrics.ExportInterval.D() != time.Minute || *tc.Traces.SampleRatio != 0.25 || tc.Traces.DBStatements ||
		tc.OTLP.Headers["Authorization"] != "Bearer from-file" || tc.OTLP.Headers["X-Tenant"] != "ops" || tc.ServiceName != "auth" {
		t.Fatalf("telemetry %+v", tc)
	}
	// Metrics only to Prometheus, or only traces over OTLP; grpc; plain http to localhost.
	for _, y := range []string{
		`telemetry: {otlp: {endpoint: "https://otel.example.com"}, metrics: {enabled: false}, traces: {enabled: true}}`,
		`telemetry: {otlp: {endpoint: "otel.example.com:4317", protocol: grpc}}`,
		`telemetry: {otlp: {endpoint: "http://localhost:4318", insecure: true}}`,
		`telemetry: {otlp: {endpoint: "[::1]:4317", protocol: grpc, insecure: true}}`,
	} {
		if _, err := Parse([]byte(base+y+"\n"), dir); err != nil {
			t.Errorf("%s: %v", y, err)
		}
	}
	for name, y := range map[string]string{
		"traces without endpoint":  `telemetry: {traces: {enabled: true}}`,
		"metrics without endpoint": `telemetry: {metrics: {enabled: true}}`,
		"headers without endpoint": `telemetry: {otlp: {headers: {a: b}}}`,
		"unknown protocol":         `telemetry: {otlp: {endpoint: "https://otel.example.com", protocol: thrift}}`,
		"plain http":               `telemetry: {otlp: {endpoint: "http://otel.example.com:4318"}}`,
		"insecure remote":          `telemetry: {otlp: {endpoint: "http://otel.example.com:4318", insecure: true}}`,
		"insecure remote grpc":     `telemetry: {otlp: {endpoint: "otel.example.com:4317", protocol: grpc, insecure: true}}`,
		"insecure https":           `telemetry: {otlp: {endpoint: "https://localhost:4318", insecure: true}}`,
		"url credentials":          `telemetry: {otlp: {endpoint: "https://u:p@otel.example.com"}}`,
		"url query":                `telemetry: {otlp: {endpoint: "https://otel.example.com/?token=x"}}`,
		"grpc url":                 `telemetry: {otlp: {endpoint: "https://otel.example.com:4317", protocol: grpc}}`,
		"bad header":               `telemetry: {otlp: {endpoint: "https://otel.example.com", headers: {"a b": c}}}`,
		"missing headers file":     `telemetry: {otlp: {endpoint: "https://otel.example.com", headers_file: nope}}`,
		"short interval":           `telemetry: {otlp: {endpoint: "https://otel.example.com"}, metrics: {export_interval: 1s}}`,
		"long timeout":             `telemetry: {otlp: {endpoint: "https://otel.example.com", timeout: 5m}}`,
		"ratio":                    `telemetry: {traces: {sample_ratio: 2}}`,
		"attribute name":           `telemetry: {resource_attributes: {"Bad Name": x}}`,
		"metrics on public port":   `metrics: {listen: ":8080"}`,
	} {
		if _, err := Parse([]byte(base+y+"\n"), dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
