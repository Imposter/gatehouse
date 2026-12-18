package server

import (
	"net/http"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// The account page's phone number. A number is saved only once the code texted to it is
// typed back, so the account's number is always one its owner can receive messages on.
// Until then the number it had, if any, stays. An admin MFA reset removes it.

// apiPhoneStart texts a code to the number the user wants to add.
func (s *Server) apiPhoneStart(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().SMSEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	_, user, ok := s.accountChange(w, r, true)
	if !ok || !s.confirmedForNewSignIn(w, user) {
		return
	}
	var body struct {
		Phone string `json:"phone"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	phone := normPhone(body.Phone)
	if !config.E164.MatchString(phone) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_phone"})
		return
	}
	if !s.sendSMSCode(w, r, codeKeyPhone+user.ID, user, phone, "verify") {
		return
	}
	writeJSON(w, http.StatusOK, apiCodeSent{Sent: true})
}

// apiPhoneVerify saves the number once the code texted to it comes back.
func (s *Server) apiPhoneVerify(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().SMSEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	_, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if !s.attemptCode(r, user) {
		writeJSON(w, http.StatusTooManyRequests, apiError{Error: "locked"})
		return
	}
	ctx := r.Context()
	c, ok := s.checkCode(ctx, codeKeyPhone+user.ID, user.ID, body.Code)
	if !ok {
		s.failed(r, user, store.ThrottleCode)
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_code"})
		return
	}
	hadFactor := s.hasEnrolledFactor(ctx, user.ID)
	if err := s.store.SetPhone(ctx, user.ID, c.Target, true); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "phone_verified", UserID: user.ID, Detail: map[string]any{"phone": maskPhone(c.Target)}})
	var out apiRecoveryCodes
	if s.cfg().SMSSecondFactor() {
		s.audit(r, store.AuditEvent{Event: "mfa_added", UserID: user.ID, Detail: map[string]any{"method": "sms"}})
		s.notifySignInAdded(r, user, func(m mailText) string { return m.T("mail.sign_in_added.sms", "phone", maskPhone(c.Target)) })
		if n, _ := s.store.RecoveryCodesLeft(ctx, user.ID); n == 0 && !hadFactor {
			codes := s.newRecoveryCodes(r, user.ID)
			out.RecoveryCodes = &codes
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// apiPhoneRemove removes the account's number.
func (s *Server) apiPhoneRemove(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	ctx := r.Context()
	if user.Phone == "" {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	if err := s.store.SetPhone(ctx, user.ID, "", false); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.store.DeleteLoginCode(ctx, codeKeyPhone+user.ID)
	if !s.hasEnrolledFactor(ctx, user.ID) {
		s.store.DeleteRecoveryCodes(ctx, user.ID)
	}
	s.audit(r, store.AuditEvent{Event: "phone_removed", UserID: user.ID})
	w.WriteHeader(http.StatusNoContent)
}
