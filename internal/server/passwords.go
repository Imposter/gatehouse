package server

import (
	"context"
	"net/http"

	"github.com/Imposter/gatehouse/internal/password"
)

// Passwords, on the server's side: the rules and the hashing are in internal/password.

// checkNewPassword returns why a new password is refused, or "" when it is acceptable.
func (s *Server) checkNewPassword(ctx context.Context, pw string, who password.Owner) string {
	code, err := s.passwords.Check(ctx, s.cfg(), pw, who)
	if err != nil {
		s.log.Warn("password breach check unavailable", "accepted", code == "", "err", err)
	}
	return code
}

// refusePassword answers a request whose new password the policy refused.
func refusePassword(w http.ResponseWriter, code string) {
	status := http.StatusBadRequest
	if code == password.BreachCheckUnavailable {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, apiError{Error: code})
}

// writeBusy answers a request that found no hash slot.
func writeBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
}
