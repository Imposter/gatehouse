package server

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Imposter/gatehouse/internal/store"
)

// Impersonation: a console user with the impersonation permission signs in as a user for
// a while (admin.console.impersonation.ttl), to see what they see. The impersonation is a
// session of the user's own that names the console user (Session.ImpersonatorID): every
// token issued from it carries act: {sub: <console user>} (RFC 8693 §4.1), it can't change
// the user's security settings or approve anything on their behalf, and ending it (or its
// running out) returns the browser to the console user's own session, which a cookie of
// its own keeps meanwhile. Each start, end and token is audited.

const cookieImpReturn = "gh_imp_return"

type impersonateBody struct {
	Reason string `json:"reason"`
}

func (s *Server) adminImpersonate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c := callerOf(r)
	imp := s.cfg().Console()
	if imp == nil || imp.Impersonation == nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	if c.token || c.sess == nil {
		writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "console_only", Description: "impersonation starts from the admin console"})
		return
	}
	if !c.impersonate {
		writeJSON(w, http.StatusForbidden, apiError{Error: "forbidden"})
		return
	}
	var body impersonateBody
	if !decodeBody(w, r, &body) {
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if n := utf8.RuneCountInString(reason); n < 10 || n > 500 {
		writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_reason", Description: "say why, in 10 to 500 characters"})
		return
	}
	target, err := s.store.User(ctx, r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	if target.ID == c.user.ID || target.Disabled {
		writeJSON(w, http.StatusBadRequest, apiErrorDesc{Error: "invalid_target", Description: "not yourself, nor a disabled user"})
		return
	}
	if level, can := s.consoleAccess(ctx, target); (level != levelNone || can) && !imp.Impersonation.AllowAdmins {
		writeJSON(w, http.StatusForbidden, apiErrorDesc{Error: "target_is_admin", Description: "console users can't be impersonated (impersonation.allow_admins)"})
		return
	}
	ttl := imp.Impersonation.TTL.D()
	sid, sess, err := s.store.CreateImpersonation(ctx, target.ID, c.user.ID, r.UserAgent(), ipFrom(ctx), ttl)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	// The console user's own session waits in a cookie of its own (it already was in a
	// cookie, and stays as valid as it was).
	s.setCookie(w, cookieImpReturn, s.cookieValue(r, cookieSession), s.cfg().Tokens.SessionMax.D())
	s.setCookie(w, cookieSession, sid, ttl)
	s.audit(r, store.AuditEvent{Event: "impersonation_started", UserID: target.ID, Detail: map[string]any{
		"by": adminBy(r), "admin_id": c.user.ID, "reason": reason, "expires_at": sess.ExpiresAt, "session": store.SID(sess.IDHash)}})
	if imp.Impersonation.Notify() && target.Email != "" {
		m := s.mailText(r, target)
		s.sendMail(r, mailChange, target.Email, letter{
			text:    m,
			Subject: m.T("mail.impersonation.subject"),
			Intro:   m.T("mail.impersonation.intro", "admin", consoleName(c.user)),
			Note:    m.T("mail.impersonation.note"),
		})
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.uiURL("account", nil)})
}

func consoleName(u *store.User) string {
	if u.Name != "" && u.Email != "" {
		return u.Name + " (" + u.Email + ")"
	}
	if u.Email != "" {
		return u.Email
	}
	return u.ID
}

// apiEndImpersonation ends the impersonation the browser is in, and returns it to the
// console user's own session.
func (s *Server) apiEndImpersonation(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r, sess.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	if sess.ImpersonatorID == "" {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "not_impersonating"})
		return
	}
	s.store.RevokeSession(r.Context(), sess.IDHash, "")
	s.deliveries.poke()
	s.audit(r, store.AuditEvent{Event: "impersonation_ended", UserID: user.ID, Detail: map[string]any{"by": "admin:" + sess.ImpersonatorID, "admin_id": sess.ImpersonatorID, "session": store.SID(sess.IDHash)}})
	s.clearCookie(w, cookieSession)
	s.restoreAfterImpersonation(w, r)
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.cfg().URL("/admin/")})
}

// restoreAfterImpersonation puts the console user's own session back in place when the
// browser holds one waiting and is no longer in a live impersonation.
func (s *Server) restoreAfterImpersonation(w http.ResponseWriter, r *http.Request) {
	back := s.cookieValue(r, cookieImpReturn)
	if back == "" {
		return
	}
	if sess, _ := s.currentSession(r); sess != nil && sess.ImpersonatorID != "" {
		return // still impersonating
	}
	s.clearCookie(w, cookieImpReturn)
	if own, _, err := s.store.ActiveSession(r.Context(), back, s.cfg().Tokens.SessionIdle.D()); err == nil && own.ImpersonatorID == "" {
		s.setCookie(w, cookieSession, back, time.Until(time.Unix(own.ExpiresAt, 0)))
	}
}

// impersonating refuses a call an impersonation may not make (the user's security
// settings, and approvals on their behalf).
func (s *Server) impersonating(w http.ResponseWriter, sess *store.Session) bool {
	if sess != nil && sess.ImpersonatorID != "" {
		writeJSON(w, http.StatusForbidden, apiError{Error: "impersonating"})
		return true
	}
	return false
}

// apiImpersonation tells the UI about the impersonation the browser is in, for its banner.
type apiImpersonation struct {
	Admin     string `json:"admin"`
	ExpiresAt int64  `json:"expires_at"`
	// CSRF is the session's token, for the banner's end button.
	CSRF string `json:"csrf"`
}

func (s *Server) impersonationOf(r *http.Request, sess *store.Session) *apiImpersonation {
	if sess == nil || sess.ImpersonatorID == "" {
		return nil
	}
	name := sess.ImpersonatorID
	if a, err := s.store.User(r.Context(), sess.ImpersonatorID); err == nil {
		name = consoleName(a)
	}
	return &apiImpersonation{Admin: name, ExpiresAt: sess.ExpiresAt, CSRF: sess.CSRF}
}
