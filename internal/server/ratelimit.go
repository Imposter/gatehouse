package server

import (
	"net/http"

	"github.com/Imposter/gatehouse/internal/clientnet"
)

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
		ok := r.Method == http.MethodOptions || s.allowRate(r.Context(), name, clientnet.Source(ip)) // IPv6 by /64
		if clientnet.IsIPv6(ip) {
			for _, wd := range wider {
				if ok && r.Method != http.MethodOptions && s.limits[name+wd.name] != nil {
					ok = s.allowRate(r.Context(), name+wd.name, clientnet.Prefix(ip, 32, wd.v6))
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
