package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/Imposter/gatehouse/internal/config"
)

// Router serves several realms from one listener. Each realm is a Server of its own (its
// issuer, keys, clients, users and limits) and the router sends each request to the realm
// whose routes it matches: by the issuer's path when the realms share a host, and by host
// as well when they don't (so a reverse proxy must pass the Host header on).
type Router struct {
	realms []*Server
	mux    *http.ServeMux
	hsts   bool // a realm is served over https
}

// NewRouter combines the realms' servers. Their configurations must come from one
// config.Config (its Realms), which has already checked that their routes can't collide.
func NewRouter(realms ...*Server) (r *Router, err error) {
	if len(realms) == 0 {
		return nil, errors.New("no realms")
	}
	// By host name: ServeMux matches a request's host without its port.
	hosts := map[string]bool{}
	atRoot := false
	for _, s := range realms {
		u, _ := url.Parse(s.cfg().Issuer)
		hosts[u.Hostname()] = true
		atRoot = atRoot || s.cfg().IssuerPath() == ""
	}
	byHost := len(hosts) > 1
	r = &Router{realms: realms, mux: http.NewServeMux()}
	// Rate limits and email and text message quotas are the server's, not each realm's: someone who can reach
	// several realms gets no more requests, and an address no more mail, than with one. The
	// router's routes are registered below, after this, so they count against these.
	// So are the counts in Redis (redis is a server-wide setting): one client for all.
	for _, s := range realms[1:] {
		s.limits, s.mailQuota, s.smsQuota = realms[0].limits, realms[0].mailQuota, realms[0].smsQuota
		if s.shared != nil {
			s.shared.close()
		}
		s.shared = realms[0].shared
	}
	for _, s := range realms {
		r.hsts = r.hsts || strings.HasPrefix(s.cfg().Issuer, "https://")
	}
	defer func() {
		// ServeMux panics on patterns that collide.
		if p := recover(); p != nil {
			r, err = nil, fmt.Errorf("realms' routes collide: %v", p)
		}
	}()
	for _, s := range realms {
		host := ""
		if byHost {
			u, _ := url.Parse(s.cfg().Issuer)
			host = u.Hostname()
		}
		s.routes(r.mux, host)
	}
	// A health check for the whole server (gatehouse health), whatever host it is asked on,
	// unless a realm at the root of the only host already answers it.
	if byHost || !atRoot {
		r.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, req *http.Request) {
			noteRoute(req)
			writeJSON(w, http.StatusOK, healthOK)
		})
		// The realms share the database and Redis: the first one's readiness is all of
		// theirs.
		r.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, req *http.Request) {
			noteRoute(req)
			realms[0].handleReady(w, req)
		})
	}
	return r, nil
}

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The headers every response gets; the realm's handler adds its own.
	r = rt.realms[0].prepare(w, r)
	// On every response, routed or not, as a single realm's server does. Browsers ignore
	// the header on plain-HTTP responses, so an http (localhost) realm beside is unaffected.
	if rt.hsts {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	rt.mux.ServeHTTP(w, r)
}

// Realms lists the realms' servers, in the order configured.
func (rt *Router) Realms() []*Server { return rt.realms }

// Realm returns the server of realm id, or nil.
func (rt *Router) Realm(id string) *Server {
	for _, s := range rt.realms {
		if s.Realm() == id {
			return s
		}
	}
	return nil
}

// Prune prunes every realm's state.
func (rt *Router) Prune(ctx context.Context) error {
	var errs []error
	for _, s := range rt.realms {
		if err := s.Prune(ctx); err != nil {
			errs = append(errs, fmt.Errorf("realm %s: %w", s.Realm(), err))
		}
	}
	return errors.Join(errs...)
}

// RunMail runs every realm's mail worker (each sends its own realm's mail, with its smtp
// settings) until ctx is done, and returns once they have all stopped.
func (rt *Router) RunMail(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range rt.realms {
		wg.Go(func() { s.RunMail(ctx) })
	}
	wg.Wait()
}

// RunDeliveries runs every realm's notification and webhook workers (Server.RunDeliveries)
// until ctx is done and they have finished.
func (rt *Router) RunDeliveries(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range rt.realms {
		wg.Go(func() { s.RunDeliveries(ctx) })
	}
	wg.Wait()
}

// Close releases what the realms share (the Redis client).
func (rt *Router) Close() error { return rt.realms[0].Close() }

// HealthPath is where `gatehouse health` asks: the router's own /healthz, or the only
// realm's.
func HealthPath(cfg *config.Config) string {
	if len(cfg.Realms()) > 1 {
		return "/healthz"
	}
	return cfg.IssuerPath() + "/healthz"
}
