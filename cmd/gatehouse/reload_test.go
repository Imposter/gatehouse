package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/metrics"
	"github.com/Imposter/gatehouse/internal/telemetry"
)

func TestReload(t *testing.T) {
	retireAfter = 50 * time.Millisecond
	dir := t.TempDir()
	path := filepath.Join(dir, "gatehouse.yaml")
	write := func(src string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(src+"data_dir: "+filepath.Join(dir, "data")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("issuer: http://localhost:8080\n")
	cfg, hash, err := loadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tel, err := telemetry.Setup(context.Background(), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer tel.Shutdown(context.Background())
	m, err := metrics.New(tel.Meters, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	builds := 0
	r, err := newReloader(ctx, path, cfg, hash, slog.New(slog.DiscardHandler), func(c *config.Config) (handler, func() error, error) {
		builds++
		return newHandler(c, st, slog.New(slog.DiscardHandler), m, nil, configFile{})
	})
	if err != nil {
		t.Fatal(err)
	}
	r.run()
	status := func(p string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost:8080"+p, nil))
		return w.Code
	}
	if status("/.well-known/openid-configuration") != 200 {
		t.Fatal("discovery")
	}

	if changed, err := r.Reload(false); changed || err != nil {
		t.Errorf("unchanged file: %v %v", changed, err)
	}
	if r.Applied() != hash {
		t.Error("the applied hash isn't the file's")
	}
	write("issuer: http://localhost:8080/auth\n")
	if changed, err := r.Reload(false); !changed || err != nil {
		t.Fatalf("reload: %v %v", changed, err)
	}
	applied := r.Applied()
	if applied == hash {
		t.Error("the applied hash didn't change")
	}
	select {
	case <-r.Changed():
	default:
		t.Error("the change wasn't signalled")
	}
	if status("/auth/.well-known/openid-configuration") != 200 || status("/.well-known/openid-configuration") == 200 {
		t.Error("the new issuer isn't served")
	}

	// What can't be applied leaves the running configuration as it is, and is
	// reported once.
	for src, want := range map[string]string{
		"issuer: http://localhost:8080/other\nlisten: \":9999\"\n":          "restart",
		"issuer: http://localhost:8080/other\nlocal: {signup: sometimes}\n": "doesn't load",
	} {
		write(src)
		if changed, err := r.Reload(false); changed || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v %v", src, changed, err)
		}
		if changed, err := r.Reload(false); changed || err != nil {
			t.Errorf("%q reported again: %v", src, err)
		}
		if status("/auth/.well-known/openid-configuration") != 200 {
			t.Errorf("%q: the running configuration changed", src)
		}
		if r.Applied() != applied {
			t.Errorf("%q: the applied hash is the file's that didn't apply", src)
		}
	}

	// SIGHUP reloads even when the file is the same.
	write("issuer: http://localhost:8080/auth\n")
	r.Reload(false)
	n := builds
	if changed, err := r.Reload(true); !changed || err != nil || builds != n+1 {
		t.Errorf("forced: %v %v", changed, err)
	}
	select {
	case <-r.Changed():
		t.Error("a reload of the same file was signalled as a change")
	default:
	}

	// The watcher notices a change by itself, and reloads on SIGHUP.
	hup := make(chan os.Signal, 1)
	go r.watch(ctx, 10*time.Millisecond, hup)
	write("issuer: http://localhost:8080/watched\n")
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	waitFor("the watcher didn't reload", func() bool { return status("/watched/.well-known/openid-configuration") == 200 })
	r.mu.Lock()
	n = builds
	r.mu.Unlock()
	hup <- os.Interrupt
	waitFor("SIGHUP didn't reload", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return builds == n+1 })

	time.Sleep(4 * retireAfter) // the replaced servers close
	r.mu.Lock()
	left := len(r.retired)
	r.mu.Unlock()
	if left != 0 {
		t.Errorf("%d generations not closed", left)
	}
	cancel()
	wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wcancel()
	if !r.wait(wctx) {
		t.Error("workers didn't stop")
	}
	if err := r.Close(); err != nil {
		t.Error(err)
	}
}

func TestRestartNeeded(t *testing.T) {
	dir := t.TempDir()
	parse := func(src string) *config.Config {
		c, err := config.Parse([]byte("issuer: http://localhost:8080\n"+src), dir)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	base := parse("")
	if got := restartNeeded(base, parse("local: {signup: open}\nrate_limits: {token: 5}\n")); len(got) != 0 {
		t.Errorf("realm settings: %v", got)
	}
	if got := restartNeeded(base, parse("listen: \":9000\"\nmetrics: {listen: \"127.0.0.1:9100\"}\n")); strings.Join(got, ",") != "listen,metrics" {
		t.Errorf("server settings: %v", got)
	}
}
