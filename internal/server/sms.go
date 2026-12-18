package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/sms"
	"github.com/Imposter/gatehouse/internal/store"
)

// One-time codes by text message (the sms section): a second factor, and the check that a
// phone number added on the account page is the person's. The code is stored like an
// emailed one (bound to what it is for, an HMAC, five guesses); with Twilio Verify, Twilio
// makes and checks the code and the stored row only binds and counts the guesses.

// ---- sending and checking codes ------------------------------------------------------------

// smsSecondFactor reports whether u can take a second step by text message.
func (s *Server) smsSecondFactor(u *store.User) bool {
	return s.cfg().SMSSecondFactor() && s.sms != nil && u.PhoneVerified && u.Phone != "" && s.cfg().SMS.PhoneAllowed(u.Phone)
}

func userPhone(u *store.User) string { return u.Phone }

// normPhone takes the spaces, dashes, dots and brackets people type out of a number.
func normPhone(p string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '.', '(', ')':
			return -1
		}
		return r
	}, strings.TrimSpace(p))
}

// maskPhone keeps a number's country code and last two digits, for logs and audit events.
func maskPhone(p string) string {
	if len(p) < 6 {
		return "+…"
	}
	return p[:3] + strings.Repeat("•", len(p)-5) + p[len(p)-2:]
}

// sendSMSCode makes a code for key, stores it and texts it to phone. It writes the error
// answer itself and returns false if nothing was sent. purpose names the message
// (mail.sms.<purpose>).
func (s *Server) sendSMSCode(w http.ResponseWriter, r *http.Request, key string, u *store.User, phone, purpose string) bool {
	cfg := &s.cfg().SMS
	if s.sms == nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return false
	}
	if !config.E164.MatchString(phone) || !cfg.PhoneAllowed(phone) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "phone_not_allowed"})
		return false
	}
	ctx := r.Context()
	l := cfg.Limits
	hour := quotaWindow{
		keys:   []string{"num:" + phone, "src:" + sourceKey(ipFrom(ctx))},
		limits: []int{l.PerNumberPerHour, l.PerNetworkPerHour},
		window: time.Hour,
	}
	day := quotaWindow{
		keys:   []string{"num:" + phone, "acct:" + s.cfg().RealmID() + ":" + u.ID, "realm:" + s.cfg().RealmID()},
		limits: []int{l.PerNumberPerDay, l.PerAccountPerDay, l.DailyCap},
		window: 24 * time.Hour,
	}
	if !s.allowSMS(ctx, hour, day) {
		s.log.Warn("text message dropped: limit reached", "purpose", purpose)
		s.audit(r, store.AuditEvent{Event: "sms_dropped", UserID: u.ID, Detail: map[string]any{"purpose": purpose, "to": maskPhone(phone)}})
		writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
		return false
	}
	code := newDigits(cfg.CodeLength)
	hash := s.codeHash(key, code)
	if s.sms.OwnCodes() {
		// The provider makes the code; the stored one is random and never sent, so only the
		// provider's check can pass.
		hash, code = s.codeHash(key, newDigits(16)), ""
	}
	if err := s.store.PutLoginCode(ctx, &store.LoginCode{Key: key, UserID: u.ID, Target: phone, CodeHash: hash}, cfg.CodeTTL.D(), 0); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return false
	}
	m := s.mailText(r, u)
	text := m.T("mail.sms."+purpose, "code", code, "duration", m.duration(cfg.CodeTTL.D()))
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.Timeout.D())
	defer cancel()
	if err := s.sms.Send(sctx, sms.Message{To: phone, Text: text, Code: code, Locale: m.cat.Tag}); err != nil {
		s.log.Warn("text message not sent", "err", err)
		s.store.DeleteLoginCode(ctx, key)
		s.audit(r, store.AuditEvent{Event: "sms_failed", UserID: u.ID, Detail: map[string]any{"purpose": purpose, "to": maskPhone(phone)}})
		writeJSON(w, http.StatusBadGateway, apiError{Error: "sms_failed"})
		return false
	}
	s.audit(r, store.AuditEvent{Event: "sms_sent", UserID: u.ID, Detail: map[string]any{"purpose": purpose, "to": maskPhone(phone)}})
	return true
}

// checkCode uses up one guess at the code stored under key for userID, and returns the
// code's row if the guess was right (the code is then used). A code sent by text message
// through a provider that makes its own is checked with the provider.
func (s *Server) checkCode(ctx context.Context, key, userID, typed string) (*store.LoginCode, bool) {
	c, err := s.store.TryLoginCode(ctx, key, maxCodeAttempts)
	if err != nil || c.UserID != userID {
		return nil, false
	}
	ok := false
	if strings.HasPrefix(c.Target, "+") && s.sms != nil && s.sms.OwnCodes() {
		typed = strings.NewReplacer(" ", "", "-", "").Replace(typed)
		if len(typed) >= 4 && len(typed) <= 10 && strings.Trim(typed, "0123456789") == "" {
			cctx, cancel := context.WithTimeout(ctx, s.cfg().SMS.Timeout.D())
			ok, err = s.sms.Check(cctx, c.Target, typed)
			cancel()
			if err != nil {
				s.log.Warn("text message code not checked", "err", err)
			}
		}
	} else {
		ok = s.codeMatches(c, typed)
	}
	if !ok {
		return nil, false
	}
	if used, err := s.store.UseLoginCode(ctx, c.Key); err != nil || !used {
		return nil, false
	}
	return c, true
}
