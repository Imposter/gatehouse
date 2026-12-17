package server

import (
	"net/http"
	"net/netip"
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

// exhausted reports whether key has no request left, without using one.
func (l *limiter) exhausted(key string) bool {
	if l.perMinute <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return false
	}
	return min(l.perMinute, b.tokens+time.Since(b.last).Minutes()*l.perMinute) < 1
}

// IPv6 allocations get a larger share each, so one customer's /56 or a site's /48 can't
// multiply its allowance by using many addresses, while clients elsewhere are unaffected.
// IPv4 has no such step: an IPv4 /24 or /16 is often shared by strangers (carrier NAT, a
// campus, a cloud region), and IPv4 addresses are scarce enough to limit one by one.
var wider = []struct {
	name   string
	v6     int
	factor int
}{{"/56", 56, 4}, {"/48", 48, 16}}

// widerGroups are the limits that also apply to wider networks: the ones an attacker gains
// from spreading out (guessing passwords, filling the registration cap). Token and API
// traffic from shared networks (a company's NAT, a cloud region) is left alone.
var widerGroups = []string{"login", "register", "device_guess"}

func (s *Server) limit(name string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := ipFrom(r.Context())
		ok := r.Method == http.MethodOptions || s.allowRate(r.Context(), name, sourceKey(ip)) // IPv6 by /64
		if a, err := netip.ParseAddr(ip); err == nil && a.Unmap().Is6() && !nat64.Contains(a) {
			for _, wd := range wider {
				if ok && r.Method != http.MethodOptions && s.limits[name+wd.name] != nil {
					ok = s.allowRate(r.Context(), name+wd.name, prefixKey(ip, 32, wd.v6))
				}
			}
		}
		if !ok {
			s.metrics.RateLimited(s.Realm(), name)
			w.Header().Set("Retry-After", "60")
			writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "rate limit exceeded")
			return
		}
		h.ServeHTTP(w, r)
	})
}
