package store

import (
	"context"
	"sync"
	"testing"
	"time"
)

func claimAll(t *testing.T, s *Store) []*OutboxMail {
	t.Helper()
	got, err := s.ClaimMail(context.Background(), time.Minute, 10)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// Only the oldest message per recipient can be claimed, and the next one only once it is
// gone; other recipients don't wait.
func TestOutboxOrderPerRecipient(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	for _, m := range []struct{ to, body string }{{"A@example.com", "a1"}, {"a@example.com", "a2"}, {"b@example.com", "b1"}} {
		if err := s.EnqueueMail(ctx, m.to, []byte(m.body), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	got := claimAll(t, s)
	if len(got) != 2 || string(got[0].Body) != "a1" || string(got[1].Body) != "b1" || got[0].Recipient != "a@example.com" {
		t.Fatalf("claimed %+v", got)
	}
	if more := claimAll(t, s); len(more) != 0 {
		t.Fatalf("claimed again while leased: %+v", more)
	}
	if err := s.FinishMail(ctx, got[0]); err != nil {
		t.Fatal(err)
	}
	next := claimAll(t, s)
	if len(next) != 1 || string(next[0].Body) != "a2" {
		t.Fatalf("after a1: %+v", next)
	}
}

// A failed message waits out its delay, and holds back the recipient's later mail meanwhile.
func TestOutboxRetryDelay(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	s.EnqueueMail(ctx, "a@example.com", []byte("a1"), time.Hour)
	s.EnqueueMail(ctx, "a@example.com", []byte("a2"), time.Hour)
	got := claimAll(t, s)
	if err := s.RetryMail(ctx, got[0], time.Hour); err != nil {
		t.Fatal(err)
	}
	if more := claimAll(t, s); len(more) != 0 {
		t.Fatalf("claimed during the delay: %+v", more)
	}
	s.db.Exec(`UPDATE mail_outbox SET next_at = 0`) // the delay has passed
	again := claimAll(t, s)
	if len(again) != 1 || string(again[0].Body) != "a1" || again[0].Attempts != 2 {
		t.Fatalf("after the delay: %+v", again)
	}
	// The earlier claim is no longer the holder's: it can't finish the message.
	s.FinishMail(ctx, got[0])
	if n, _ := s.PendingMail(ctx); n != 2 {
		t.Fatalf("stale claim removed a message: %d left", n)
	}
}

// A lease that runs out (the worker died) lets another worker take the message.
func TestOutboxLeaseExpires(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	s.EnqueueMail(ctx, "a@example.com", []byte("a1"), time.Hour)
	if got, _ := s.ClaimMail(ctx, 0, 10); len(got) != 1 {
		t.Fatalf("claimed %d", len(got))
	}
	got := claimAll(t, s)
	if len(got) != 1 || got[0].Attempts != 2 {
		t.Fatalf("after the lease ran out: %+v", got)
	}
}

// Workers claiming at once never get the same message.
func TestOutboxConcurrentClaims(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	for i := range 20 {
		s.EnqueueMail(ctx, string(rune('a'+i))+"@example.com", []byte("x"), time.Hour)
	}
	var mu sync.Mutex
	seen := map[int64]int{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			got, err := s.ClaimMail(ctx, time.Minute, 20)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			for _, m := range got {
				seen[m.ID]++
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	if len(seen) != 20 {
		t.Fatalf("claimed %d of 20", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("message %d claimed %d times", id, n)
		}
	}
}

// Prune drops mail that expired unsent.
func TestOutboxPrune(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	s.EnqueueMail(ctx, "a@example.com", []byte("old"), -time.Minute)
	s.EnqueueMail(ctx, "b@example.com", []byte("new"), time.Hour)
	if err := s.Prune(ctx, PruneOptions{}); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.PendingMail(ctx); n != 1 {
		t.Fatalf("%d left", n)
	}
}
