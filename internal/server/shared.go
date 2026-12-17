package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Imposter/gatehouse/internal/config"
)

// Counters that several instances should share: the request rate limits (limiter), the
// hourly email allowances (mailQuota) and the once-per-period notices (onceEvery). Each is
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

// shared is the Redis side. Keys are the prefix, the counter's kind and name, and a hash of
// the key (which may hold an email or IP address), so Redis never sees either.
type shared struct {
	rdb    *redis.Client
	prefix string

	mu        sync.Mutex
	lastWarn  time.Time
	downUntil time.Time
}

// quietLogger drops go-redis's own log lines; the server logs Redis failures itself.
type quietLogger struct{}

func (quietLogger) Printf(context.Context, string, ...any) {}

var quietOnce sync.Once

func newShared(cfg *config.Redis) (*shared, error) {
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
	return &shared{rdb: redis.NewClient(opts), prefix: cfg.KeyPrefix}, nil
}

func (r *shared) key(kind, name, k string) string {
	sum := sha256.Sum256([]byte(k))
	return r.prefix + kind + ":" + name + ":" + hex.EncodeToString(sum[:16])
}

// Ping checks that Redis answers, for start-up.
func (r *shared) ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return r.rdb.Ping(ctx).Err()
}

// tokenBucket refills perMinute tokens a minute, up to perMinute, and takes one. The time is
// Redis's own, so instances with skewed clocks agree.
var tokenBucket = redis.NewScript(`
local rate = tonumber(ARGV[1])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local b = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens, at = tonumber(b[1]), tonumber(b[2])
if tokens == nil or at == nil then tokens, at = rate, now end
tokens = math.min(rate, tokens + math.max(0, now - at) / 60000 * rate)
local ok = 0
if tokens >= 1 then tokens = tokens - 1; ok = 1 end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'at', tostring(now))
redis.call('PEXPIRE', KEYS[1], 120000)
return ok
`)

func (r *shared) allowRate(ctx context.Context, name, k string, perMinute float64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	n, err := tokenBucket.Run(ctx, r.rdb, []string{r.key("rate", name, k)}, perMinute).Int()
	return n == 1, err
}

// slidingQuota records one event against every key if each has had fewer than its limit in
// the window, as mailQuota does: an event refused by one limit counts against none.
var slidingQuota = redis.NewScript(`
local window = tonumber(ARGV[1])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
for i, k in ipairs(KEYS) do
  redis.call('ZREMRANGEBYSCORE', k, '-inf', now - window)
  if redis.call('ZCARD', k) >= tonumber(ARGV[i + 2]) then return 0 end
end
for _, k in ipairs(KEYS) do
  redis.call('ZADD', k, now, ARGV[2])
  redis.call('PEXPIRE', k, window)
end
return 1
`)

func (r *shared) allowQuota(ctx context.Context, keys []string, limits []int, window time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, sharedOpTimeout)
	defer cancel()
	rkeys := make([]string, len(keys))
	args := []any{window.Milliseconds(), rand.Text()}
	for i, k := range keys {
		rkeys[i] = r.key("quota", "mail", k)
		args = append(args, limits[i])
	}
	n, err := slidingQuota.Run(ctx, r.rdb, rkeys, args...).Int()
	return n == 1, err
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
