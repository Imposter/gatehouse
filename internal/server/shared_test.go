package server

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/Imposter/gatehouse/internal/config"
)

func testShared(t *testing.T, mr *miniredis.Miniredis) *shared {
	t.Helper()
	r, err := newShared(&config.Redis{URL: "redis://" + mr.Addr() + "/0", KeyPrefix: "gh:"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.close() })
	return r
}

// Two instances share one rate limit, refilled by Redis's clock.
func TestSharedRateLimit(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.SetTime(time.Unix(1_700_000_000, 0))
	a, b := testShared(t, mr), testShared(t, mr)
	ctx := context.Background()
	var got []bool
	for _, r := range []*shared{a, b, a, b} {
		ok, err := r.allowRate(ctx, "login", "198.51.100.7", 3)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ok)
	}
	if got[0] != true || got[1] != true || got[2] != true || got[3] != false {
		t.Fatalf("allowed %v, want three of four", got)
	}
	if ok, _ := a.allowRate(ctx, "login", "198.51.100.8", 3); !ok {
		t.Fatal("another address was limited")
	}
	mr.SetTime(time.Unix(1_700_000_020, 0)) // a third of a minute: one token back
	if ok, _ := b.allowRate(ctx, "login", "198.51.100.7", 3); !ok {
		t.Fatal("not refilled")
	}
	if ok, _ := b.allowRate(ctx, "login", "198.51.100.7", 3); ok {
		t.Fatal("refilled too much")
	}
}

// The hourly allowance is shared, and a message refused by one key counts against none.
func TestSharedMailQuota(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.SetTime(time.Unix(1_700_000_000, 0))
	a, b := testShared(t, mr), testShared(t, mr)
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
	mr.SetTime(time.Unix(1_700_003_601, 0))
	if !allow(a, []string{"to:x"}, []int{2}) {
		t.Fatal("not allowed again after the hour")
	}
}

func TestSharedOnce(t *testing.T) {
	mr := miniredis.RunT(t)
	a, b := testShared(t, mr), testShared(t, mr)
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
	r := testShared(t, mr)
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
	s := &Server{log: slog.New(slog.DiscardHandler), limits: map[string]*limiter{"login": newLimiter(2)}}
	s.shared = testShared(t, mr)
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

// The scripts on a real Redis (or Valkey), when GATEHOUSE_TEST_REDIS names one: miniredis
// runs Lua on another engine.
func TestSharedOnRealRedis(t *testing.T) {
	u := os.Getenv("GATEHOUSE_TEST_REDIS")
	if u == "" {
		t.Skip("GATEHOUSE_TEST_REDIS not set")
	}
	r, err := newShared(&config.Redis{URL: u, KeyPrefix: "ghtest:" + rand.Text() + ":"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	ctx := context.Background()
	var got []bool
	for range 4 {
		ok, err := r.allowRate(ctx, "login", "198.51.100.7", 3)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ok)
	}
	if !got[0] || !got[1] || !got[2] || got[3] {
		t.Fatalf("rate: %v", got)
	}
	q1, err1 := r.allowQuota(ctx, []string{"to:x", "src:n"}, []int{2, 1}, time.Hour)
	q2, err2 := r.allowQuota(ctx, []string{"to:x", "src:n"}, []int{2, 1}, time.Hour)
	q3, err3 := r.allowQuota(ctx, []string{"to:x", "src:m"}, []int{2, 1}, time.Hour)
	if !q1 || q2 || !q3 || errors.Join(err1, err2, err3) != nil {
		t.Fatalf("quota: %v %v %v %v", q1, q2, q3, errors.Join(err1, err2, err3))
	}
	o1, err1 := r.allowOnce(ctx, "k", time.Minute)
	o2, err2 := r.allowOnce(ctx, "k", time.Minute)
	if !o1 || o2 || errors.Join(err1, err2) != nil {
		t.Fatalf("once: %v %v", o1, o2)
	}
}
