package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// The heartbeat records the instance with the applied config file's hash, records a new
// hash as soon as a reload signals it, and removes the instance when serve stops.
func TestHeartbeat(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var applied atomic.Pointer[[32]byte]
	first := sha256.Sum256([]byte("one"))
	applied.Store(&first)
	changed := make(chan struct{}, 1)
	h := newHeartbeat(st, "inst-1", func() [32]byte { return *applied.Load() }, changed, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.run(ctx) }()
	seen := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			list, err := st.Instances(context.Background(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if want == "" && len(list) == 0 || len(list) == 1 && list[0].ID == "inst-1" && list[0].ConfigHash == want && list[0].Version == version {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("instances %+v, want hash %q", list, want)
			}
		}
	}
	seen(hex.EncodeToString(first[:]))
	second := sha256.Sum256([]byte("two"))
	applied.Store(&second)
	changed <- struct{}{} // long before the next beat (30s)
	seen(hex.EncodeToString(second[:]))
	cancel()
	<-done
	seen("")
}
