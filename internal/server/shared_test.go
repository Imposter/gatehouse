package server

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/Imposter/gatehouse/internal/config"
)

// testClock is a clock tests move by hand.
type testClock struct{ t time.Time }

func (c *testClock) now() time.Time      { return c.t }
func (c *testClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newTestClock() *testClock           { return &testClock{t: time.Unix(1_700_000_000-1_700_000_000%3600, 0)} } // on the hour

func testShared(t *testing.T, mr *miniredis.Miniredis, clock *testClock) *shared {
	t.Helper()
	r, err := newShared(&config.Redis{URL: "redis://" + mr.Addr() + "/0", KeyPrefix: "gh:"}, []byte("test mac key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if clock != nil {
		r.now = clock.now
	}
	t.Cleanup(func() { r.close() })
	return r
}

// Two instances share one rate limit, over a sliding minute.
func TestSharedRateLimit(t *testing.T) {
	mr := miniredis.RunT(t)
	clock := newTestClock()
	a, b := testShared(t, mr, clock), testShared(t, mr, clock)
	ctx := context.Background()
	allow := func(r *shared, ip string) bool {
		ok, err := r.allowRate(ctx, "login", ip, 3)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	got := []bool{allow(a, "198.51.100.7"), allow(b, "198.51.100.7"), allow(a, "198.51.100.7"), allow(b, "198.51.100.7")}
	if !got[0] || !got[1] || !got[2] || got[3] {
		t.Fatalf("allowed %v, want three of four", got)
	}
	if !allow(a, "198.51.100.8") {
		t.Fatal("another address was limited")
	}
	clock.add(30 * time.Second)
	if allow(a, "198.51.100.7") {
		t.Fatal("allowed again within the minute")
	}
	// A third of the way into the next minute, two thirds of the last minute's 3 still
	// count: one more is allowed, not two. The refused requests didn't count.
	clock.add(50 * time.Second)
	if !allow(b, "198.51.100.7") || allow(b, "198.51.100.7") {
		t.Fatal("the sliding window let the wrong number through")
	}
	clock.add(2 * time.Minute)
	if !allow(a, "198.51.100.7") {
		t.Fatal("not allowed after the window")
	}
}

// The hourly allowance is shared, and a message refused by one key counts against none.
func TestSharedMailQuota(t *testing.T) {
	mr := miniredis.RunT(t)
	clock := newTestClock()
	a, b := testShared(t, mr, clock), testShared(t, mr, clock)
	ctx := context.Background()
	allow := func(r *shared, keys []string, limits []int) bool {
		ok, err := r.allowQuota(ctx, keys, limits, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !allow(a, []string{"to:x", "src:n"}, []int{2, 1}) {
		t.Fatal("first refused")
	}
	if allow(b, []string{"to:x", "src:n"}, []int{2, 1}) {
		t.Fatal("source over its limit allowed")
	}
	// The refusal didn't count against to:x.
	if !allow(b, []string{"to:x", "src:m"}, []int{2, 1}) {
		t.Fatal("second to x refused")
	}
	if allow(a, []string{"to:x"}, []int{2}) {
		t.Fatal("third to x allowed")
	}
	clock.add(2*time.Hour + time.Second)
	if !allow(a, []string{"to:x"}, []int{2}) {
		t.Fatal("not allowed again after the hour")
	}
}

func TestSharedOnce(t *testing.T) {
	mr := miniredis.RunT(t)
	a, b := testShared(t, mr, nil), testShared(t, mr, nil)
	ctx := context.Background()
	if ok, err := a.allowOnce(ctx, "password_known:u1", time.Minute); !ok || err != nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, err := b.allowOnce(ctx, "password_known:u1", time.Minute); ok || err != nil {
		t.Fatalf("second, from another instance: %v %v", ok, err)
	}
	mr.FastForward(time.Minute + time.Second)
	if ok, _ := b.allowOnce(ctx, "password_known:u1", time.Minute); !ok {
		t.Fatal("not allowed after the period")
	}
}

// Keys hold neither addresses nor emails, only hashes, under the prefix.
func TestSharedKeysHashed(t *testing.T) {
	mr := miniredis.RunT(t)
	r := testShared(t, mr, nil)
	ctx := context.Background()
	r.allowRate(ctx, "login", "198.51.100.7", 3)
	r.allowQuota(ctx, []string{"0:alice@example.com"}, []int{2}, time.Hour)
	r.allowOnce(ctx, "password_known:user-1", time.Minute)
	keys := mr.Keys()
	if len(keys) != 3 {
		t.Fatalf("keys %v", keys)
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "gh:") || strings.Contains(k, "198.51") || strings.Contains(k, "alice") || strings.Contains(k, "user-1") {
			t.Fatalf("key %q", k)
		}
	}
}

// With Redis gone, each instance counts on its own instead of refusing or allowing everything.
func TestSharedFallsBack(t *testing.T) {
	mr := miniredis.RunT(t)
	s := &Server{log: slog.New(slog.DiscardHandler), limits: map[string]*limiter{"login": newLimiter(2)}, mailQuota: &mailQuota{}}
	s.shared = testShared(t, mr, nil)
	ctx := context.Background()
	if !s.allowRate(ctx, "login", "a") {
		t.Fatal("refused with Redis up")
	}
	mr.Close()
	got := []bool{s.allowRate(ctx, "login", "a"), s.allowRate(ctx, "login", "a"), s.allowRate(ctx, "login", "a")}
	if !got[0] || !got[1] || got[2] {
		t.Fatalf("with Redis down: %v, want the local limit of 2", got)
	}
	if !s.allowNotice(ctx, "k", time.Minute) || s.allowNotice(ctx, "k", time.Minute) {
		t.Fatal("notices without Redis")
	}
	if !s.allowMail(ctx, []string{"k"}, []int{1}) || s.allowMail(ctx, []string{"k"}, []int{1}) {
		t.Fatal("mail quota without Redis")
	}
}

// A whole server with redis configured: its limits are in Redis.
func TestServerUsesRedis(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	e := newEnv(t, "redis: {url: \"redis://"+mr.Addr()+"\"}\n")
	if e.gh.shared == nil {
		t.Fatal("redis not used")
	}
	e.gh.limits["authorize"] = newLimiter(2)
	b := e.browser()
	codes := []int{}
	for range 3 {
		res := b.get(e.cfg.URL("/authorize?client_id=nobody"))
		codes = append(codes, res.StatusCode)
	}
	if codes[2] != 429 || codes[0] == 429 {
		t.Fatalf("statuses %v", codes)
	}
	if len(mr.Keys()) == 0 {
		t.Fatal("nothing in Redis")
	}
}

// Text message limits span an hour and a day across instances; a message refused by the
// daily limit takes nothing from the hourly one.
func TestSharedSMSQuotas(t *testing.T) {
	mr := miniredis.RunT(t)
	clock := newTestClock()
	a, b := testShared(t, mr, clock), testShared(t, mr, clock)
	ctx := context.Background()
	allow := func(r *shared, hourLimit, dayLimit int) bool {
		ok, err := r.allowQuotas(ctx, "sms", []quotaWindow{
			{keys: []string{"num:+1"}, limits: []int{hourLimit}, window: time.Hour},
			{keys: []string{"realm:x"}, limits: []int{dayLimit}, window: 24 * time.Hour},
		})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !allow(a, 2, 1) || allow(b, 2, 1) {
		t.Fatal("daily cap not shared")
	}
	// The refused one didn't count against the hour: one more fits there.
	if !allow(b, 2, 5) || allow(a, 2, 5) {
		t.Fatal("hourly limit counted a refused message")
	}
	clock.add(2*time.Hour + time.Second)
	if !allow(a, 2, 5) {
		t.Fatal("not allowed after the hour")
	}
	// The in-memory fallback behaves the same.
	q := newSMSQuota()
	h := quotaWindow{keys: []string{"num:+1"}, limits: []int{2}}
	if !q.allow(h, quotaWindow{keys: []string{"r"}, limits: []int{1}}) || q.allow(h, quotaWindow{keys: []string{"r"}, limits: []int{1}}) {
		t.Fatal("memory: daily cap")
	}
	if !q.allow(h, quotaWindow{keys: []string{"r2"}, limits: []int{5}}) || q.allow(h, quotaWindow{keys: []string{"r2"}, limits: []int{5}}) {
		t.Fatal("memory: hourly limit counted a refused message")
	}
}
