package main

import (
	"context"
	"encoding/hex"
	"log/slog"
	"os"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// The heartbeat: serve records itself in the database (store.Instance) when it starts,
// every heartbeatEvery, and at once when a reload applies another config file, so the
// console can warn when the instances sharing the database run different configurations
// or versions. The configuration is told apart by the SHA-256 of the config file's bytes
// as applied (what the reloader hashes); secrets read from other files are not part of it.
// An instance that stops removes its row; one that dies is no longer live after
// server.InstanceLive and its row is pruned a day later.

var heartbeatEvery = 30 * time.Second

type heartbeat struct {
	st      *store.Store
	in      store.Instance
	applied func() [32]byte
	changed <-chan struct{}
	log     *slog.Logger
}

func newHeartbeat(st *store.Store, id string, applied func() [32]byte, changed <-chan struct{}, log *slog.Logger) *heartbeat {
	host, _ := os.Hostname()
	return &heartbeat{st: st, applied: applied, changed: changed, log: log,
		in: store.Instance{ID: id, Hostname: host, Version: version, StartedAt: time.Now().Unix()}}
}

func (h *heartbeat) beat(ctx context.Context) {
	sum := h.applied()
	h.in.ConfigHash = hex.EncodeToString(sum[:])
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := h.st.Heartbeat(ctx, &h.in); err != nil && ctx.Err() == nil {
		h.log.Warn("recording this instance in the database", "err", err)
	}
}

// run beats until ctx is done, then removes the instance.
func (h *heartbeat) run(ctx context.Context) {
	t := time.NewTicker(heartbeatEvery)
	defer t.Stop()
	for {
		h.beat(ctx)
		select {
		case <-ctx.Done():
			rm, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := h.st.RemoveInstance(rm, h.in.ID); err != nil {
				h.log.Warn("removing this instance from the database", "err", err)
			}
			return
		case <-t.C:
		case <-h.changed:
		}
	}
}
