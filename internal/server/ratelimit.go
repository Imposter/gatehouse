package server

import (
	"net/http"
	"sync"
	"time"
)

// limiter is a per-IP token bucket: limit requests per minute, refilled continuously.
type limiter struct {
	perMinute float64
	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perMinute int) *limiter {
	return &limiter{perMinute: float64(perMinute), buckets: map[string]*bucket{}, lastSweep: time.Now()}
}

func (l *limiter) allow(key string) bool {
	if l.perMinute <= 0 {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 2*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastSweep = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.perMinute, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.perMinute, b.tokens+now.Sub(b.last).Minutes()*l.perMinute)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Server) limit(name string, h http.Handler) http.Handler {
	l := s.limits[name]
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := sourceKey(ipFrom(r.Context())) // IPv6 by /64
		if r.Method != http.MethodOptions && (!l.allow(key) || (name == "login" && !s.limits["login_all"].allow("*"))) {
			w.Header().Set("Retry-After", "60")
			writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "rate limit exceeded")
			return
		}
		h.ServeHTTP(w, r)
	})
}
