package server

import (
	"net/http"
	"net/url"
	"time"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/limits"
	"github.com/Imposter/gatehouse/internal/store"
)

// Refused sign-ins. When Gatehouse turns a sign-in request down on its error page (an
// unknown or refused client, a redirect URI that doesn't match, a malformed request, an
// expired or foreign sign-in, a failed upstream sign-in), the page says little on purpose.
// The operator gets the real reason: a log line, and a sign_in_refused audit event with the
// client_id, the reason, the source address and the user if one is signed in, which the
// admin audit view shows.
//
// Anyone can call /authorize with made-up client_ids, so these are bounded: per source
// network, and in all. Past either limit a refusal is still shown to the browser, but not
// recorded; a warning once a minute says some weren't.

const (
	refusalsPerNetwork = 10  // a minute, per /24 or /48
	refusalsInAll      = 120 // a minute, across every network
)

type refusalLimits struct {
	network, all *limits.Limiter
}

func newRefusalLimits() refusalLimits {
	return refusalLimits{network: limits.NewLimiter(refusalsPerNetwork), all: limits.NewLimiter(refusalsInAll)}
}

// refuseSignIn shows the error page with code, after recording why.
func (s *Server) refuseSignIn(w http.ResponseWriter, r *http.Request, code, clientID, reason string) {
	s.noteRefusal(r, code, clientID, reason)
	s.errorPage(w, r, code)
}

// noteRefusal records a refused sign-in request, within the limits.
func (s *Server) noteRefusal(r *http.Request, code, clientID, reason string) {
	ip := ipFrom(r.Context())
	if !s.refusals.network.Allow(clientnet.Prefix(ip, 24, 48)) || !s.refusals.all.Allow("") {
		if s.notices.Allow("refusals-not-recorded", time.Minute) {
			s.log.Warn("refused sign-ins are arriving faster than they are recorded; some are not logged or audited", "ip", ip)
		}
		return
	}
	clientID = truncate(clientID, 256)
	reason = truncate(reason, 512)
	var userID string
	if _, u := s.currentSession(r); u != nil {
		userID = u.ID
	}
	s.log.Info("sign-in refused", "error", code, "client_id", clientID, "reason", reason, "path", r.URL.Path, "user", userID, "ip", ip)
	s.audit(r, store.AuditEvent{Event: "sign_in_refused", ClientID: clientID, UserID: userID,
		Detail: map[string]any{"error": code, "reason": reason, "path": r.URL.Path}})
}

// uriForLog is a URI the request asked for, without its query or fragment (which could
// carry anything), for a refusal's reason.
func uriForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return truncate(raw, 128)
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return truncate(u.String(), 256)
}
