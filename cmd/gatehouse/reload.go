package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Imposter/gatehouse/internal/config"
)

// Reloading the configuration without a restart. serve watches the config file, and
// reloads it on SIGHUP too (which also rereads the files secrets come from). A change
// that loads builds new servers for the realms and swaps them in: requests that started
// on the old ones finish there, and its workers (mail, deliveries, pruning) stop once the
// new ones have started. A change that doesn't load is logged, and the running
// configuration stays.

func restartNeeded(old, cur *config.Config) []string {
	values := func(c *config.Config) []any {
		return []any{c.Listen, c.DataDir, c.Database, c.SecretKeyFile, c.Metrics, c.Telemetry}
	}
	var changed []string
	a, b := values(old), values(cur)
	for i, k := range config.RestartKeys {
		x, _ := yaml.Marshal(a[i])
		y, _ := yaml.Marshal(b[i])
		if !bytes.Equal(x, y) {
			changed = append(changed, k)
		}
	}
	return changed
}

// retireAfter is how long replaced servers stay open for the requests that started on
// them: longer than the HTTP server's write timeout.
var retireAfter = 40 * time.Second

// generation is one configuration's servers and their workers.
type generation struct {
	h          handler
	unregister func() error
	cancel     context.CancelFunc
	done       chan struct{} // closed when its workers have stopped
}

type reloader struct {
	path  string
	log   *slog.Logger
	build func(*config.Config) (handler, func() error, error)

	ctx     context.Context // serve's: the workers stop when it is done
	cur     atomic.Pointer[generation]
	workers sync.WaitGroup // every generation's

	// applied is the hash of the config file the running configuration was loaded from
	// (hash below is the file's last looked at, which may not have loaded); changed is
	// signalled when it changes.
	applied atomic.Pointer[[32]byte]
	changed chan struct{}

	mu      sync.Mutex // one reload at a time; guards what follows
	cfg     *config.Config
	hash    [32]byte
	retired []*generation
	timers  []*time.Timer
}

// loadFile reads and parses the config file, returning the bytes' hash with it.
func loadFile(path string) (*config.Config, [32]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, [32]byte{}, err
	}
	cfg, err := config.Parse(raw, filepath.Dir(path))
	return cfg, sha256.Sum256(raw), err
}

// newReloader builds the servers for cfg, which loadFile read from path with this hash.
// The workers start with run.
func newReloader(ctx context.Context, path string, cfg *config.Config, hash [32]byte, log *slog.Logger, build func(*config.Config) (handler, func() error, error)) (*reloader, error) {
	h, unregister, err := build(cfg)
	if err != nil {
		return nil, err
	}
	r := &reloader{path: path, log: log, build: build, ctx: ctx, cfg: cfg, hash: hash, changed: make(chan struct{}, 1)}
	r.cur.Store(&generation{h: h, unregister: unregister})
	r.applied.Store(&hash)
	return r, nil
}

// Applied is the SHA-256 of the config file's bytes the running configuration was loaded
// from. Changed is signalled after a reload that applied another file.
func (r *reloader) Applied() [32]byte        { return *r.applied.Load() }
func (r *reloader) Changed() <-chan struct{} { return r.changed }

func (r *reloader) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.cur.Load().h.ServeHTTP(w, req)
}

func (r *reloader) ReadyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.cur.Load().h.ReadyHandler().ServeHTTP(w, req)
	})
}

// run starts the first generation's workers.
func (r *reloader) run() { r.start(r.cur.Load()) }

func (r *reloader) start(g *generation) {
	ctx, cancel := context.WithCancel(r.ctx)
	g.cancel, g.done = cancel, make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			if err := g.h.Prune(ctx); err != nil && ctx.Err() == nil {
				r.log.Warn("prune failed", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	// Queued mail is sent by every instance's worker, and queued back-channel
	// notifications (logout tokens, CIBA pings) and webhooks delivered. When they stop
	// they finish the messages they are sending; anything left is sent by another worker.
	wg.Go(func() { g.h.RunMail(ctx) })
	wg.Go(func() { g.h.RunDeliveries(ctx) })
	r.workers.Add(1)
	go func() {
		wg.Wait()
		close(g.done)
		r.workers.Done()
	}()
}

// Reload rereads the config file and, if it changed (or force), applies it. It reports
// whether the running configuration changed.
func (r *reloader) Reload(force bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cfg, hash, err := loadFile(r.path)
	if hash == r.hash && !force {
		return false, nil
	}
	r.hash = hash // a change that fails is reported once, not at every look
	if err != nil {
		return false, fmt.Errorf("the config file doesn't load, so the running configuration stays: %w", err)
	}
	if keys := restartNeeded(r.cfg, cfg); len(keys) > 0 {
		return false, fmt.Errorf("%v changed: restart Gatehouse to apply the change; the running configuration stays", keys)
	}
	h, unregister, err := r.build(cfg)
	if err != nil {
		return false, fmt.Errorf("the new configuration can't start, so the running configuration stays: %w", err)
	}
	g := &generation{h: h, unregister: unregister}
	r.start(g)
	old := r.cur.Swap(g)
	r.cfg = cfg
	if *r.applied.Swap(&hash) != hash {
		select {
		case r.changed <- struct{}{}:
		default:
		}
	}
	r.retire(old)
	return true, nil
}

// retire stops a replaced generation: its metrics and workers now, its servers once the
// requests that started on them are done.
func (r *reloader) retire(g *generation) {
	if err := g.unregister(); err != nil {
		r.log.Warn("unregistering metrics", "err", err)
	}
	if g.cancel != nil {
		g.cancel()
	}
	r.retired = append(r.retired, g)
	r.timers = append(r.timers, time.AfterFunc(retireAfter, func() {
		if g.done != nil {
			<-g.done
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if i := slices.Index(r.retired, g); i >= 0 {
			r.retired = slices.Delete(r.retired, i, i+1)
			g.h.Close()
		}
	}))
}

// watch reloads when the config file changes, until ctx is done.
func (r *reloader) watch(ctx context.Context, every time.Duration, hup <-chan os.Signal) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-hup:
			force = true
		}
		changed, err := r.Reload(force)
		switch {
		case err != nil:
			r.log.Error("config reload", "err", err)
		case changed:
			r.log.Info("config reloaded", "file", r.path)
		case force:
			r.log.Info("config reload: nothing changed", "file", r.path)
		}
	}
}

// wait waits for every generation's workers to stop (once serve's context is done), or
// for ctx.
func (r *reloader) wait(ctx context.Context) bool {
	done := make(chan struct{})
	go func() { r.workers.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

// Close closes every generation's servers.
func (r *reloader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.timers {
		t.Stop()
	}
	for _, g := range r.retired {
		g.h.Close()
	}
	r.retired = nil
	g := r.cur.Load()
	g.unregister()
	return g.h.Close()
}
