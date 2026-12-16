package server

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// sourceKey groups client addresses the way they are allocated: an IPv4 address on its own,
// an IPv6 address by its /64 (one host or home network can use any address in it).
func sourceKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// attempt reserves one password or code guess against the account, before it is checked.
// The limit is per account and source network (max_failed_logins), so a stranger can't
// lock the owner out from elsewhere, plus an account-wide ceiling ten times higher against
// guesses spread over many networks; the owner is emailed when that one trips.
func (s *Server) attempt(r *http.Request, userID, email string) bool {
	max := s.cfg.Local.MaxFailedLogins
	a, err := s.store.ReserveAttempt(r.Context(), userID, sourceKey(ipFrom(r.Context())), max, 10*max, s.cfg.Local.Lockout.D())
	if err != nil {
		return false
	}
	if a.AccountLocked && email != "" {
		s.audit(r, store.AuditEvent{Event: "account_locked", UserID: userID})
		s.sendMail(r, email, "Too many sign-in attempts",
			"There were many wrong passwords or codes for your account, so signing in with a password is paused for "+
				human(s.cfg.Local.Lockout.D())+". If this wasn't you, consider changing your password. Passkeys and linked sign-ins still work.")
	}
	return a.Allowed
}

// loginGate caps how many sign-in requests wait for a password hash at once; beyond that
// they are turned away rather than queued without bound.
type loginGate chan struct{}

func (g loginGate) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case g <- struct{}{}:
			defer func() { <-g }()
			h.ServeHTTP(w, r)
		case <-time.After(2 * time.Second):
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
		}
	})
}
