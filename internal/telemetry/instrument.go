package telemetry

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"gorm.io/gorm"

	"github.com/Imposter/gatehouse/internal/metrics"
)

// ---- outbound HTTP -------------------------------------------------------------------------

// transport makes a client span for each outbound request and sends the trace context on
// (traceparent). The span holds the method, scheme, host and status: never the path or the
// query (an upstream's or client's URLs can carry identifiers), and no header.
type transport struct {
	base   http.RoundTripper
	tracer trace.Tracer
	name   string
}

// Transport instruments rt (nil: http.DefaultTransport) for tp; peer names what it talks to
// (upstream, webhook, captcha, ...), as the span's gatehouse.peer. Without tp, rt itself.
func Transport(rt http.RoundTripper, tp trace.TracerProvider, peer string) http.RoundTripper {
	if tp == nil {
		return rt
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &transport{base: rt, tracer: tp.Tracer(metrics.Scope), name: peer}
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	method := metrics.KnownMethod(r.Method)
	ctx, span := t.tracer.Start(r.Context(), method, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		attribute.String("http.request.method", method),
		attribute.String("url.scheme", r.URL.Scheme),
		attribute.String("server.address", r.URL.Hostname()),
		attribute.String("gatehouse.peer", t.name),
	))
	defer span.End()
	r = r.Clone(ctx)
	Propagator.Inject(ctx, propagation.HeaderCarrier(r.Header))
	res, err := t.base.RoundTrip(r)
	if err != nil {
		// The kind of failure only: an error's text can name addresses and URLs.
		span.SetAttributes(attribute.String("error.type", errorType(err)))
		span.SetStatus(codes.Error, "")
		return nil, err
	}
	span.SetAttributes(attribute.Int("http.response.status_code", res.StatusCode))
	if res.StatusCode >= 400 {
		span.SetAttributes(attribute.String("error.type", strconv.Itoa(res.StatusCode)))
		span.SetStatus(codes.Error, "")
	}
	return res, nil
}

func errorType(err error) string {
	if t, ok := err.(interface{ Timeout() bool }); ok && t.Timeout() {
		return "timeout"
	}
	return "connection"
}

// Client returns c with its transport instrumented (c itself without tp).
func Client(c *http.Client, tp trace.TracerProvider, peer string) *http.Client {
	if tp == nil {
		return c
	}
	cc := *c
	cc.Transport = Transport(c.Transport, tp, peer)
	return &cc
}

// ---- the database --------------------------------------------------------------------------

// GormTracing makes a client span for each database statement: named "<operation> <table>",
// with the database system, operation and table. The SQL text (with placeholders, never
// the values) only with statements; errors are recorded by kind, not message (a database's
// message can quote the values, an email address or a hash).
type GormTracing struct {
	Tracer     trace.TracerProvider
	Statements bool
	// System is db.system.name: "postgresql" or "sqlite" from the dialect when empty.
	System string
}

func (GormTracing) Name() string { return "gatehouse:tracing" }

// Initialize registers the callbacks.
func (g GormTracing) Initialize(db *gorm.DB) error {
	tracer := g.Tracer.Tracer(metrics.Scope)
	if g.System == "" {
		g.System = db.Dialector.Name()
		if g.System == "postgres" {
			g.System = "postgresql"
		}
	}
	before := func(op string) func(*gorm.DB) {
		return func(tx *gorm.DB) {
			ctx, span := tracer.Start(tx.Statement.Context, op, trace.WithSpanKind(trace.SpanKindClient),
				trace.WithAttributes(attribute.String("db.system.name", g.System), attribute.String("db.operation.name", op)))
			tx.InstanceSet("gatehouse:span", spanState{span, op, tx.Statement.Context})
			tx.Statement.Context = ctx
		}
	}
	after := func(tx *gorm.DB) {
		v, ok := tx.InstanceGet("gatehouse:span")
		if !ok {
			return
		}
		st := v.(spanState)
		span := st.span
		tx.Statement.Context = st.parent
		defer span.End()
		op := st.op
		if op == "ROW" || op == "RAW" {
			// Name raw statements by their leading keyword (never more of the text).
			if f := strings.Fields(tx.Statement.SQL.String()); len(f) > 0 {
				switch k := strings.ToUpper(f[0]); k {
				case "SELECT", "INSERT", "UPDATE", "DELETE", "WITH":
					op = k
				}
			}
			span.SetAttributes(attribute.String("db.operation.name", op))
			span.SetName(op)
		}
		if t := tx.Statement.Table; t != "" {
			span.SetAttributes(attribute.String("db.collection.name", t))
			span.SetName(op + " " + t)
		}
		if g.Statements {
			span.SetAttributes(attribute.String("db.query.text", tx.Statement.SQL.String()))
		}
		if err := tx.Error; err != nil && err != gorm.ErrRecordNotFound {
			span.SetAttributes(attribute.String("error.type", "db_error"))
			span.SetStatus(codes.Error, "")
		}
	}
	cb := db.Callback()
	for _, c := range []struct {
		op       string
		register func(string, func(*gorm.DB)) error
		after    func(string, func(*gorm.DB)) error
	}{
		{"INSERT", cb.Create().Before("gorm:create").Register, cb.Create().After("gorm:create").Register},
		{"SELECT", cb.Query().Before("gorm:query").Register, cb.Query().After("gorm:query").Register},
		{"UPDATE", cb.Update().Before("gorm:update").Register, cb.Update().After("gorm:update").Register},
		{"DELETE", cb.Delete().Before("gorm:delete").Register, cb.Delete().After("gorm:delete").Register},
		{"ROW", cb.Row().Before("gorm:row").Register, cb.Row().After("gorm:row").Register},
		{"RAW", cb.Raw().Before("gorm:raw").Register, cb.Raw().After("gorm:raw").Register},
	} {
		name := "gatehouse:trace_" + strings.ToLower(c.op)
		if err := c.register(name+"_before", before(c.op)); err != nil {
			return err
		}
		if err := c.after(name+"_after", after); err != nil {
			return err
		}
	}
	return nil
}

type spanState struct {
	span   trace.Span
	op     string
	parent context.Context
}

// ---- Redis ---------------------------------------------------------------------------------

// RedisHook makes a client span for each Redis command (or pipeline), named by the
// command: never its keys or values, and an error by kind (redis.Nil, a miss, isn't one).
func RedisHook(tp trace.TracerProvider) redis.Hook {
	return redisHook{tracer: tp.Tracer(metrics.Scope)}
}

type redisHook struct{ tracer trace.Tracer }

func (redisHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h redisHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		name := strings.ToUpper(cmd.Name())
		ctx, span := h.start(ctx, name)
		defer span.End()
		return h.end(span, next(ctx, cmd))
	}
}

func (h redisHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		ctx, span := h.start(ctx, "PIPELINE")
		span.SetAttributes(attribute.Int("db.operation.batch.size", len(cmds)))
		defer span.End()
		return h.end(span, next(ctx, cmds))
	}
}

func (h redisHook) start(ctx context.Context, op string) (context.Context, trace.Span) {
	return h.tracer.Start(ctx, op, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(
		attribute.String("db.system.name", "redis"), attribute.String("db.operation.name", op)))
}

func (redisHook) end(span trace.Span, err error) error {
	if err != nil && err != redis.Nil {
		span.SetAttributes(attribute.String("error.type", "redis_error"))
		span.SetStatus(codes.Error, "")
	}
	return err
}
