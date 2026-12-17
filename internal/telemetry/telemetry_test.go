package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

func recorder() (*tracetest.SpanRecorder, *sdktrace.TracerProvider) {
	rec := tracetest.NewSpanRecorder()
	return rec, sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec), sdktrace.WithSampler(sdktrace.AlwaysSample()))
}

func attrs(s sdktrace.ReadOnlySpan) map[attribute.Key]string {
	m := map[attribute.Key]string{}
	for _, kv := range s.Attributes() {
		m[kv.Key] = kv.Value.Emit()
	}
	return m
}

// Outbound requests carry the trace on, and their spans hold no path, query or header.
func TestTransport(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(502)
	}))
	defer srv.Close()
	if Transport(http.DefaultTransport, nil, "x") != http.DefaultTransport {
		t.Error("no tracer provider: not the transport itself")
	}
	rec, tp := recorder()
	c := Client(srv.Client(), tp, "webhook")
	ctx, parent := tp.Tracer("test").Start(context.Background(), "parent")
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+"/hooks/user-123?token=secret-value", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer secret-value")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	parent.End()
	if req.Header.Get("traceparent") != "" {
		t.Error("the caller's request was changed")
	}
	tpHeader := got.Get("traceparent")
	spans := rec.Ended()
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	s := spans[0]
	if s.Name() != "POST" || s.SpanKind() != trace.SpanKindClient || s.Parent().SpanID() != parent.SpanContext().SpanID() {
		t.Errorf("span %s %v parent %v", s.Name(), s.SpanKind(), s.Parent())
	}
	if want := "00-" + s.SpanContext().TraceID().String() + "-" + s.SpanContext().SpanID().String() + "-01"; tpHeader != want {
		t.Errorf("traceparent %q, want %q", tpHeader, want)
	}
	a := attrs(s)
	if a["gatehouse.peer"] != "webhook" || a["http.response.status_code"] != "502" || a["error.type"] != "502" || a["server.address"] != "127.0.0.1" || a["url.scheme"] != "http" {
		t.Errorf("attributes %v", a)
	}
	for k, v := range a {
		if strings.Contains(v, "user-123") || strings.Contains(v, "secret-value") || strings.Contains(v, "/hooks") {
			t.Errorf("%s holds %q", k, v)
		}
	}
	// A connection failure is recorded by kind, not by its text (which names the address).
	srv.Close()
	req, _ = http.NewRequest("GET", srv.URL+"/x", nil)
	if _, err := c.Do(req); err == nil {
		t.Fatal("closed server answered")
	}
	if a := attrs(rec.Ended()[2]); a["error.type"] != "connection" || len(rec.Ended()[2].Events()) != 0 {
		t.Errorf("failure %v", a)
	}
}

// A remote parent can't force recording: it is sampled by Gatehouse's ratio.
func TestSampler(t *testing.T) {
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(Sampler(0)))
	tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	remote := trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled, Remote: true})
	_, span := tp.Tracer("t").Start(trace.ContextWithRemoteSpanContext(context.Background(), remote), "x")
	if span.SpanContext().IsSampled() || span.SpanContext().TraceID() != tid {
		t.Errorf("remote sampled parent: sampled %v, trace %s", span.SpanContext().IsSampled(), span.SpanContext().TraceID())
	}
	tp = sdktrace.NewTracerProvider(sdktrace.WithSampler(Sampler(1)))
	ctx, root := tp.Tracer("t").Start(context.Background(), "root")
	if !root.SpanContext().IsSampled() {
		t.Error("ratio 1 doesn't sample")
	}
	tp0 := sdktrace.NewTracerProvider(sdktrace.WithSampler(Sampler(0)))
	if _, child := tp0.Tracer("t").Start(ctx, "child"); !child.SpanContext().IsSampled() {
		t.Error("a local sampled parent's child isn't sampled")
	}
}

// Database spans name the operation and table; the SQL only with Statements, and never
// the values or an error's message.
func TestGormTracing(t *testing.T) {
	for _, statements := range []bool{false, true} {
		st, err := store.Open(filepath.Join(t.TempDir(), "gh.db"))
		if err != nil {
			t.Fatal(err)
		}
		rec, tp := recorder()
		if err := st.DB().Use(GormTracing{Tracer: tp, Statements: statements}); err != nil {
			t.Fatal(err)
		}
		ctx, parent := tp.Tracer("test").Start(context.Background(), "parent")
		type row struct{ Email string }
		var rows []row
		st.DB().WithContext(ctx).Raw("SELECT email FROM users WHERE email = ?", "alice@example.com").Scan(&rows)
		st.DB().WithContext(ctx).Table("users").Where("email = ?", "alice@example.com").Find(&rows)
		st.DB().WithContext(ctx).Exec("INSERT INTO no_such_table VALUES (?)", "alice@example.com")
		parent.End()
		st.Close()
		names := map[string]map[attribute.Key]string{}
		for _, s := range rec.Ended() {
			if s.Name() == "parent" {
				continue
			}
			if s.Parent().SpanID() != parent.SpanContext().SpanID() || s.SpanKind() != trace.SpanKindClient {
				t.Errorf("%s: parent %v kind %v", s.Name(), s.Parent(), s.SpanKind())
			}
			a := attrs(s)
			names[s.Name()] = a
			for k, v := range a {
				if strings.Contains(v, "alice") {
					t.Errorf("%s: %s holds %q", s.Name(), k, v)
				}
			}
			for _, ev := range s.Events() {
				t.Errorf("%s: event %s (an error's message?)", s.Name(), ev.Name)
			}
			if _, ok := a["db.query.text"]; ok != statements {
				t.Errorf("%s: statements %v, db.query.text %q", s.Name(), statements, a["db.query.text"])
			}
		}
		if a := names["SELECT users"]; a["db.system.name"] != "sqlite" || a["db.operation.name"] != "SELECT" || a["db.collection.name"] != "users" {
			t.Errorf("spans %v", names)
		}
		// Raw statements are named by their leading keyword.
		if a := names["INSERT"]; a["error.type"] != "db_error" || names["SELECT"]["db.operation.name"] != "SELECT" {
			t.Errorf("raw statements: %v", names)
		}
		if statements && !strings.Contains(names["SELECT users"]["db.query.text"], "email = ?") {
			t.Errorf("statement %q", names["SELECT users"]["db.query.text"])
		}
	}
}

// Redis spans are named by the command, with no keys or values; a miss isn't an error.
func TestRedisHook(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	rec, tp := recorder()
	rdb.AddHook(RedisHook(tp))
	ctx := context.Background()
	rdb.Set(ctx, "k-alice@example.com", "v-secret", 0)
	rdb.Get(ctx, "missing")
	rdb.HSet(ctx, "h", "a", "b")
	rdb.Get(ctx, "h") // WRONGTYPE
	pipe := rdb.Pipeline()
	pipe.Incr(ctx, "n")
	pipe.Expire(ctx, "n", 0)
	pipe.Exec(ctx)
	var got []string
	for _, s := range rec.Ended() {
		a := attrs(s)
		got = append(got, s.Name()+":"+a["error.type"])
		for k, v := range a {
			if strings.Contains(v, "alice") || strings.Contains(v, "secret") {
				t.Errorf("%s: %s holds %q", s.Name(), k, v)
			}
		}
		if len(s.Events()) != 0 || s.Status().Description != "" {
			t.Errorf("%s: an error's message is recorded", s.Name())
		}
	}
	// (A connection's handshake, HELLO and CLIENT, is traced too.)
	if j := strings.Join(got, " "); !strings.Contains(j, "SET: GET: HSET: GET:redis_error ") || !strings.HasSuffix(j, " PIPELINE:") {
		t.Errorf("spans %v", got)
	}
}

// Setup exports spans and metrics over OTLP/HTTP to the configured collector, with its
// headers, and serves /metrics with metrics.listen.
func TestSetupOTLP(t *testing.T) {
	type export struct{ path, auth, contentType string }
	got := make(chan export, 10)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- export{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type")}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	defer collector.Close()
	dir := t.TempDir()
	cfg, err := config.Parse([]byte("issuer: http://localhost:8080\ndata_dir: "+filepath.Join(dir, "data")+"\n"+
		"metrics: {listen: \"127.0.0.1:0\"}\n"+
		"telemetry: {otlp: {endpoint: \""+collector.URL+"\", insecure: true, headers: {Authorization: Bearer collector-token}}, traces: {enabled: true, sample_ratio: 1}}\n"), dir)
	if err != nil {
		t.Fatal(err)
	}
	tel, err := Setup(context.Background(), cfg, "v9")
	if err != nil {
		t.Fatal(err)
	}
	if tel.Meters == nil || tel.Tracer == nil || tel.Prometheus == nil {
		t.Fatalf("setup %+v", tel)
	}
	c, _ := tel.Meters.Meter("t").Int64Counter("t.count")
	c.Add(context.Background(), 1)
	_, span := tel.Tracer.Tracer("t").Start(context.Background(), "x")
	span.End()
	rec := httptest.NewRecorder()
	tel.Prometheus.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "t_count_total 1") {
		t.Errorf("prometheus: %s", rec.Body.String())
	}
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(got)
	paths := map[string]bool{}
	for e := range got {
		paths[e.path] = true
		if e.auth != "Bearer collector-token" || e.contentType != "application/x-protobuf" {
			t.Errorf("export %+v", e)
		}
	}
	if !paths["/v1/traces"] || !paths["/v1/metrics"] {
		t.Errorf("exported %v", paths)
	}
	// Nothing configured: nothing set up.
	cfg, _ = config.Parse([]byte("issuer: http://localhost:8080\ndata_dir: "+filepath.Join(dir, "data")+"\n"), dir)
	if tel, err := Setup(context.Background(), cfg, "v9"); err != nil || tel.Meters != nil || tel.Tracer != nil || tel.Prometheus != nil {
		t.Errorf("default setup %+v %v", tel, err)
	}
}
