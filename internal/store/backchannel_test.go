package store

import (
	"context"
	"sync"
	"testing"
	"time"
)

func countWhere(t *testing.T, s *Store, table, where string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := s.db.Table(table).Where(where, args...).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// Every way a session ends queues one logout for each client it gave ID tokens to.
func TestSessionEndQueuesLogouts(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	u, err := s.CreateLocalUser(ctx, "a@example.com", "A", true)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, _ := s.CreateSession(ctx, u.ID, "local", "pwd", "ua", "192.0.2.1", time.Hour)
	for _, c := range []string{"c1", "c2", "c1"} { // recorded once per client
		if err := s.RecordRPSession(ctx, sess.IDHash, c, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	if n := countWhere(t, s, "rp_sessions", "session_hash = ?", sess.IDHash); n != 2 {
		t.Fatalf("recorded %d", n)
	}
	for range 2 { // revoking twice queues once
		if _, err := s.RevokeSession(ctx, sess.IDHash, ""); err != nil {
			t.Fatal(err)
		}
	}
	if n := countWhere(t, s, "backchannel_outbox", "kind = ? AND subject = ? AND sid = ?", DeliverLogout, u.ID, SID(sess.IDHash)); n != 2 {
		t.Errorf("queued %d", n)
	}
	if n := countWhere(t, s, "rp_sessions", "1 = 1"); n != 0 {
		t.Errorf("still recorded: %d", n)
	}
	// Recording a client of a session that has already ended queues its logout at once.
	if err := s.RecordRPSession(ctx, sess.IDHash, "c3", u.ID); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, s, "backchannel_outbox", "client_id = 'c3'"); n != 1 {
		t.Errorf("late record queued %d", n)
	}

	// Moving to a new session keeps the sid; the new session's own sid is recorded beside it.
	_, s2, _ := s.CreateSession(ctx, u.ID, "local", "pwd", "ua", "192.0.2.1", time.Hour)
	_, s3, _ := s.CreateSession(ctx, u.ID, "local", "pwd", "ua", "192.0.2.1", time.Hour)
	s.RecordRPSession(ctx, s2.IDHash, "c1", u.ID)
	if err := s.MoveRPSessions(ctx, s2.IDHash, s3.IDHash); err != nil {
		t.Fatal(err)
	}
	s.RecordRPSession(ctx, s3.IDHash, "c1", u.ID)
	if n := countWhere(t, s, "rp_sessions", "session_hash = ? AND sid IN ?", s3.IDHash, []string{SID(s2.IDHash), SID(s3.IDHash)}); n != 2 {
		t.Errorf("after the move: %d", n)
	}

	// Deleting the user: the session's logouts and the user's, and nothing of theirs left.
	s.db.Exec(`DELETE FROM backchannel_outbox`)
	if err := s.CreateCIBA(ctx, NewSecret(), &CIBARequest{ClientID: "c1", UserID: u.ID, Mode: CIBAPoll, Interval: 5}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, s, "backchannel_outbox", "subject = ? AND sid <> ''", u.ID); n != 2 {
		t.Errorf("session logouts after delete: %d", n)
	}
	if n := countWhere(t, s, "backchannel_outbox", "subject = ? AND sid = ''", u.ID); n != 1 {
		t.Errorf("user logouts after delete: %d", n)
	}
	for _, tbl := range []string{"rp_sessions", "ciba_requests"} {
		if n := countWhere(t, s, tbl, "user_id = ?", u.ID); n != 0 {
			t.Errorf("%s left: %d", tbl, n)
		}
	}
}

// A queued notification is claimed by one worker only, and only in its realm.
func TestClaimDeliveries(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	other := s.Realm("other")
	for i := range 5 {
		if err := s.EnqueueDelivery(ctx, &Delivery{Kind: DeliverLogout, ClientID: "c", Subject: "u", SID: string(rune('a' + i))}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := other.ClaimDeliveries(ctx, time.Minute, 10); len(got) != 0 {
		t.Errorf("another realm claimed %d", len(got))
	}
	var mu sync.Mutex
	seen := map[int64]int{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.ClaimDeliveries(ctx, time.Minute, 10)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			for _, d := range got {
				seen[d.ID]++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != 5 {
		t.Errorf("claimed %d of 5", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("%d claimed %d times", id, n)
		}
	}
	// Released for later, it isn't due; finished, it's gone (only by its claimant).
	got, _ := s.ClaimDeliveries(ctx, time.Minute, 10)
	if len(got) != 0 {
		t.Fatalf("claimed again under lease: %d", len(got))
	}
	s.db.Exec(`UPDATE backchannel_outbox SET claimed_until = 0`)
	got, _ = s.ClaimDeliveries(ctx, time.Minute, 1)
	if len(got) != 1 || got[0].Attempts != 2 {
		t.Fatalf("reclaim %+v", got)
	}
	stale := *got[0]
	stale.Claim = "someone else"
	s.FinishDelivery(ctx, &stale)
	if n, _ := s.PendingDeliveries(ctx); n != 5 {
		t.Errorf("finished with another's claim: %d left", n)
	}
	s.RetryDelivery(ctx, got[0], time.Hour)
	if n := countWhere(t, s, "backchannel_outbox", "id = ? AND next_at > ?", got[0].ID, time.Now().Unix()); n != 1 {
		t.Error("not rescheduled")
	}
	s.FinishDelivery(ctx, got[0]) // released: the claim is no longer its
	if n, _ := s.PendingDeliveries(ctx); n != 5 {
		t.Errorf("finished after release: %d left", n)
	}
	s.db.Exec(`UPDATE backchannel_outbox SET next_at = 0`)
	got, _ = s.ClaimDeliveries(ctx, time.Minute, 1)
	s.FinishDelivery(ctx, got[0])
	if n, _ := s.PendingDeliveries(ctx); n != 4 {
		t.Errorf("after finish: %d left", n)
	}
}
