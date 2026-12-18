package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/trace"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/telemetry"
)

// Counters that several instances should share: the request rate limits (limiter), the
// hourly email allowances (mailQuota), the text message allowances (smsQuota), the once-per-period notices (onceEvery, which also
// remember used captcha tokens) and the failures that make a captcha due (failureCounts). Each is
// kept in the instance's memory, and in Redis as well when redis is configured: Redis then
// decides, and the instance's own count is the fallback for when Redis can't be reached, so
// a Redis outage never stops sign-in (the limits are then per instance again until it is
// back). Accounts' guess counting and lockouts don't come here: they are in the database.

const (
	// sharedOpTimeout bounds one Redis call, so a slow Redis can't hold requests up.
	sharedOpTimeout = 250 * time.Millisecond
	// sharedPause is how long Redis is left alone after a call fails: meanwhile the
	// instance's own counts answer at once, instead of every request waiting on a dial.
	sharedPause = 5 * time.Second
)

// shared is the Redis side. A key is the prefix, the counter's kind and name, and an HMAC
// of what is counted (an IP address, an email address, an account) under a key derived from
// secret_key_file, so Redis never holds the address, and nobody who can read Redis can test
// guesses against its keys (an IPv4 address alone would be quick to find from a plain hash).
//
// Only single commands, each atomic in Redis: INCR, EXPIRE, GET, DECR and SET NX. Windows
// are counted as two fixed buckets, the current one and the one before, the earlier
// weighted by how much of it the sliding window still covers: an estimate of the last
// window's count within a few percent, which the limits need no better than.
type shared struct {
	rdb    *redis.Client
	prefix string
	mac    []byte
	now    func() time.Time // the clock buckets are counted by; instances keep theirs in step (NTP)

	mu        sync.Mutex
	lastWarn  time.Time
	downUntil time.Time
}

// quietLogger drops go-redis's own log lines; the server logs Redis failures itself.
type quietLogger struct{}

func (quietLogger) Printf(context.Context, string, ...any) {}

var quietOnce sync.Once

func newShared(cfg *config.Redis, mac []byte, tp trace.TracerProvider) (*shared, error) {
	opts, err := redis.ParseURL(cfg.URL)
	if err != nil {
		return nil, errors.New("redis.url doesn't parse") // without the URL: it may hold the password
	}
	if cfg.Password != "" {
		opts.Password = cfg.Password
	}
	opts.DialTimeout = 2 * time.Second
	opts.ReadTimeout = sharedOpTimeout
	opts.WriteTimeout = sharedOpTimeout
	opts.MaxRetries = -1 // no retries: the fallback answers instead
	opts.DialerRetries = 1
	quietOnce.Do(func() { redis.SetLogger(quietLogger{}) })
	rdb := redis.NewClient(opts)
	if tp != nil {
		// Commands' names only: their keys are HMACs, but their values needn't be traced.
		rdb.AddHook(telemetry.RedisHook(tp))
	}
	return &shared{rdb: rdb, prefix: cfg.KeyPrefix, mac: mac, now: time.Now}, nil
}

func (r *shared) key(kind, name, k string) string {
	m := hmac.New(sha256.New, r.mac)
	m.Write([]byte(kind + "\x00" + name + "\x00" + k))
	return r.prefix + kind + ":" + name + ":" + hex.EncodeToString(m.Sum(nil)[:16])
}

// Ping checks that Redis answers, for start-up.
func (r *shared) ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return r.rdb.Ping(ctx).Err()
}

// window adds one event to each key's current bucket and returns, per key, the estimated
// count over the last window (this event included), and the current buckets' keys.
func (r *shared) window(ctx context.Context, keys []string, w time.Duration) ([]float64, []string, error) {
	now := r.now()
	n := now.UnixNano() / int64(w)
	passed := float64(now.UnixNano()%int64(w)) / float64(w) // how far into the current bucket
	cur := make([]string, len(keys))
	incr := make([]*redis.IntCmd, len(keys))
	prev := make([]*redis.StringCmd, len(keys))
	_, err := r.rdb.Pipelined(ctx, func(p redis.Pipeliner) error {
		for i, k := range keys {
			cur[i] = fmt.Sprintf("%s:%d", k, n)
			incr[i] = p.Incr(ctx, cur[i])
			p.PExpire(ctx, cur[i], 2*w+time.Minute) // long enough to be the one before
			prev[i] = p.Get(ctx, fmt.Sprintf("%s:%d", k, n-1))
		}
		return nil
	})
	if err != nil && !errors.Is(err, redis.Nil) { // an empty earlier bucket is a Nil reply
		return nil, nil, err
	}
	out := make([]float64, len(keys))
	for i := range keys {
		before, _ := prev[i].Float64() // 0 when the bucket is empty
		out[i] = float64(incr[i].Val()) + before*(1-passed)
	}
	return out, cur, nil
}

// peek returns the key's estimated count over the last window, as window would before
// adding an event, without adding one.
func (r *shared) peek(ctx context.Context, k string, w time.Duration) (float64, error) {
	now := r.now()
	n := now.UnixNano() / int64(w)
	passed := float64(now.UnixNano()%int64(w)) / float64(w)
	var cur, prev *redis.StringCmd
	_, err := r.rdb.Pipelined(ctx, func(p redis.Pipeliner) error {
		cur = p.Get(ctx, fmt.Sprintf("%s:%d", k, n))
		prev = p.Get(ctx, fmt.Sprintf("%s:%d", k, n-1))
		return nil
	})
	if err != nil && !errors.Is(err, redis.Nil) {
		return 0, err
	}
	c, _ := cur.Float64()
	before, _ := prev.Float64()
	return c + before*(1-passed), nil
}

// undo takes back the event window added, for one that was refused: refused requests and
// mail count against nothing, as in memory.
func (r *shared) undo(ctx context.Context, cur []string) error {
	_, err := r.rdb.Pipelined(ctx, func(p redis.Pipeliner) error {
		for _, k := range cur {
			p.Decr(ctx, k)
		}
		return nil
	})
	return err
}

func (r *shared) allowRate(ctx context.Context, name, k string, perMinute float64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	counts, cur, err := r.window(ctx, []string{r.key("rate", name, k)}, time.Minute)
	if err != nil {
		return false, err
	}
	if counts[0] <= perMinute {
		return true, nil
	}
	return false, r.undo(ctx, cur)
}

// rateExhausted reports whether k has no request left under the limit, without using one.
func (r *shared) rateExhausted(ctx context.Context, name, k string, perMinute float64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	c, err := r.peek(ctx, r.key("rate", name, k), time.Minute)
	if err != nil {
		return false, err
	}
	return c+1 > perMinute, nil
}

// allowQuota records one event against every key if each is within its limit for the
// window, as mailQuota does: an event refused by one limit counts against none. Between
// the count and its undo another instance may see it, and refuse a message it could have
// sent: never one more than the limits allow.
func (r *shared) allowQuota(ctx context.Context, keys []string, limits []int, window time.Duration) (bool, error) {
	return r.allowQuotas(ctx, "mail", []quotaWindow{{keys, limits, window}})
}

// quotaWindow is a set of keys, each with its limit, counted over one window.
type quotaWindow struct {
	keys   []string
	limits []int
	window time.Duration
}

// allowQuotas is allowQuota over several windows at once (text messages are limited by the
// hour and by the day): the event counts against every key, or, refused by any, none.
func (r *shared) allowQuotas(ctx context.Context, name string, ws []quotaWindow) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	var added []string
	for _, w := range ws {
		rkeys := make([]string, len(w.keys))
		for i, k := range w.keys {
			rkeys[i] = r.key("quota", name, k)
		}
		counts, cur, err := r.window(ctx, rkeys, w.window)
		if err != nil {
			if len(added) > 0 {
				r.undo(ctx, added)
			}
			return false, err
		}
		added = append(added, cur...)
		for i, c := range counts {
			if c > float64(w.limits[i]) {
				return false, r.undo(ctx, added)
			}
		}
	}
	return true, nil
}

func (r *shared) allowOnce(ctx context.Context, k string, period time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	err := r.rdb.SetArgs(ctx, r.key("once", "notice", k), "1", redis.SetArgs{Mode: "NX", TTL: period}).Err()
	if errors.Is(err, redis.Nil) {
		return false, nil // already set: the event happened within the period
	}
	return err == nil, err
}

// countFailure adds a failure of the named flow for k (captcha after_failures mode).
func (r *shared) countFailure(ctx context.Context, name, k string, w time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	_, _, err := r.window(ctx, []string{r.key("fail", name, k)}, w)
	return err
}

// failureCount is k's estimated count of the flow's failures over the last window.
func (r *shared) failureCount(ctx context.Context, name, k string, w time.Duration) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	return r.peek(ctx, r.key("fail", name, k), w)
}

// up says whether to ask Redis: not for a while after a call failed.
func (r *shared) up() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Now().After(r.downUntil)
}

// failed pauses Redis after a failed call, and says whether to log it: at most once a minute.
func (r *shared) failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.downUntil = now.Add(sharedPause)
	if now.Sub(r.lastWarn) < time.Minute {
		return false
	}
	r.lastWarn = now
	return true
}

func (r *shared) close() error { return r.rdb.Close() }

// ---- the Server's view: Redis if configured and answering, else this instance's count ----

func (s *Server) sharedFailed(err error) {
	if errors.Is(err, context.Canceled) {
		return // the client went away, not Redis
	}
	if s.shared.failed() {
		s.log.Warn("redis unavailable; limits are per instance until it is back", "err", err)
	}
}

func (s *Server) allowRate(ctx context.Context, name, key string) bool {
	l := s.limits[name]
	if l.perMinute <= 0 {
		return true
	}
	if s.shared != nil && s.shared.up() {
		ok, err := s.shared.allowRate(ctx, name, key, l.perMinute)
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return l.allow(key)
}

// rateExhausted reports whether key has no request left under the named limit, without
// using one: for limits that count only failures (wrong device codes), checked first.
func (s *Server) rateExhausted(ctx context.Context, name, key string) bool {
	l := s.limits[name]
	if l.perMinute <= 0 {
		return false
	}
	if s.shared != nil && s.shared.up() {
		ex, err := s.shared.rateExhausted(ctx, name, key, l.perMinute)
		if err == nil {
			return ex
		}
		s.sharedFailed(err)
	}
	return l.exhausted(key)
}

func (s *Server) allowMail(ctx context.Context, keys []string, limits []int) bool {
	if s.shared != nil && s.shared.up() {
		ok, err := s.shared.allowQuota(ctx, keys, limits, time.Hour)
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return s.mailQuota.allow(keys, limits)
}

// allowSMS records a text message against hourly and daily limits (see smsQuota).
func (s *Server) allowSMS(ctx context.Context, hour, day quotaWindow) bool {
	if s.shared != nil && s.shared.up() {
		ok, err := s.shared.allowQuotas(ctx, "sms", []quotaWindow{hour, day})
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return s.smsQuota.allow(hour, day)
}

func (s *Server) allowNotice(ctx context.Context, key string, period time.Duration) bool {
	if s.shared != nil && s.shared.up() {
		ok, err := s.shared.allowOnce(ctx, key, period)
		if err == nil {
			return ok
		}
		s.sharedFailed(err)
	}
	return s.notices.allow(key, period)
}
