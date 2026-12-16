package server

import (
	"net/http"
	"net/netip"

	"github.com/Imposter/gatehouse/internal/store"
)

// sourceKey groups client addresses the way they are allocated: an IPv4 address on its own,
// an IPv6 address by its /64 (one host or home network can use any address in it).
func sourceKey(ip string) string {
	return prefixKey(ip, 32, 64)
}

// prefixKey is the address's network: the first v4 bits of an IPv4 address, v6 of IPv6.
func prefixKey(ip string, v4, v6 int) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	bits := v4
	if a.Is6() {
		bits = v6
	}
	if bits >= a.BitLen() {
		return a.String()
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// attempt reserves one password guess against the account, before it is checked. The
// limit is per account and source network (max_failed_logins), so a stranger can't lock
// the owner out from elsewhere, plus an account-wide ceiling ten times higher against
// guesses spread over many networks. That ceiling pauses password sign-in from networks
// the owner hasn't signed in from before, and emails the owner when it trips.
func (s *Server) attempt(r *http.Request, userID, email string) bool {
	max := s.cfg.Local.MaxFailedLogins
	a, err := s.store.ReserveAttempt(r.Context(), userID, store.ThrottlePassword, sourceKey(ipFrom(r.Context())), max, 10*max, 10*max, s.cfg.Local.Lockout.D())
	if err != nil {
		return false
	}
	s.alert(r, userID, email, a)
	if a.AccountLocked && email != "" {
		s.audit(r, store.AuditEvent{Event: "account_locked", UserID: userID})
		s.sendMail(r, email, "Too many sign-in attempts",
			"There were many wrong passwords for your account from networks you haven't signed in from, so signing in with a password from new networks is paused for "+
				human(s.cfg.Local.Lockout.D())+". Networks you have signed in from before still work, and so do passkeys and linked sign-ins. If this wasn't you, consider changing your password.")
	}
	return a.Allowed
}

// attemptCode reserves one second-factor guess. Whoever gets this far knows the password,
// so the budget is max_failed_logins for the whole account, wherever the guesses come from
// (the owner's known networks keep their own budget).
func (s *Server) attemptCode(r *http.Request, userID string) bool {
	max := s.cfg.Local.MaxFailedLogins
	a, err := s.store.ReserveAttempt(r.Context(), userID, store.ThrottleCode, sourceKey(ipFrom(r.Context())), max, max, 2*max, s.cfg.Local.Lockout.D())
	if err != nil {
		return false
	}
	if a.Alert {
		if u, err := s.store.User(r.Context(), userID); err == nil {
			s.alert(r, userID, u.Email, a)
		}
	}
	return a.Allowed
}

// alert tells the owner when a day's wrong guesses reach the alert level without having
// tripped a lock: slow guessing is still noticed.
func (s *Server) alert(r *http.Request, userID, email string, a store.Attempt) {
	if !a.Alert || a.AccountLocked || email == "" {
		return
	}
	s.audit(r, store.AuditEvent{Event: "many_failed_logins", UserID: userID})
	s.sendMail(r, email, "Many failed sign-in attempts",
		"There were many wrong passwords or codes for your account today. If this wasn't you, someone may be guessing: consider changing your password, and adding a passkey or an authenticator app.")
}
