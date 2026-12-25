package server

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/limits"
)

// With Redis gone, each instance counts on its own instead of refusing or allowing everything.
func TestSharedFallsBack(t *testing.T) {
	mr := miniredis.RunT(t)
	s := &Server{log: slog.New(slog.DiscardHandler), limits: map[string]*limits.Limiter{"login": limits.NewLimiter(2)}, mailQuota: &limits.Quota{}}
	redis, err := limits.NewRedis(&config.Redis{URL: "redis://" + mr.Addr() + "/0", KeyPrefix: "gh:"}, []byte("test mac key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.shared = redis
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
	e.gh.limits["authorize"] = limits.NewLimiter(2)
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
