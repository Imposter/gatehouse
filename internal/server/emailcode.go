package server

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// Passwordless sign-in by email (local.email_code, local.magic_link): the user enters an
// address, gets a code (and with magic_link a link too) and types the code on the page that
// asked for it, or opens the link in the same browser.
//
// The answer to the request is the same whether or not the address has an account (an
// account with a confirmed address, not disabled): a code is made and stored either way,
// and only an account's owner is sent one, so the answer and the time it takes say nothing
// about who has an account. As with password resets, an address without an account is sent
// nothing. The code is bound to the interaction, which is bound to the browser; it works
// once, for maxCodeAttempts guesses, and each guess also counts against the account's
// sign-in throttle and lockout like a password guess.

const (
	codeKeyEmail = "email:" // + interaction hash: a sign-in code (and link)
	codeKeyMFA   = "mfa:"   // + method, ":" and interaction hash: a second step by email or text message
	codeKeyPhone = "phone:" // + user ID: confirming a phone number added on the account page
)

// apiEmailCodeStep answers a request for a sign-in code: the code page, and whether the
// email has a link too.
type apiEmailCodeStep struct {
	Stage string `json:"stage"` // email_code
	Link  bool   `json:"link"`
}

// apiEmailCode sends a sign-in code (and link) to the address, if it has an account.
func (s *Server) apiEmailCode(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().EmailSignIn() || s.mailer == nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	ix, ok := s.loginInteraction(w, r)
	if !ok {
		return
	}
	var body struct {
		Email   string `json:"email"`
		Captcha string `json:"captcha"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if !validEmail(email) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_email"})
		return
	}
	ctx := r.Context()
	keys := captchaKeys(r, email)
	if !s.checkCaptcha(w, r, config.CaptchaEmailCode, body.Captcha, captchaBinding(ix), keys) {
		return
	}
	s.captchaFailure(ctx, config.CaptchaEmailCode, keys) // every request sends an email
	u, err := s.store.UserByVerifiedEmail(ctx, email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if u != nil && s.cfg().SCIM.LinkUpstream != "" && s.scimManaged(ctx, u.ID) {
		// A provisioned account that signs in through the provider (scim.link_upstream) gets
		// no code, as if it had no account: a code would get around the provider's policy.
		u = nil
	}
	key := codeKeyEmail + ix.IDHash
	ec, ml := &s.cfg().Local.EmailCode, &s.cfg().Local.MagicLink
	code := newDigits(ec.Length)
	c := &store.LoginCode{Key: key, Target: email, CodeHash: s.codeHash(key, code)}
	link := ""
	if ml.Enabled {
		link = store.NewSecret()
		c.LinkHash = store.Hash(link)
	}
	// The mail allowance is reserved first: a request it refuses leaves the earlier code
	// working rather than replacing it with one nobody received.
	send := u != nil && s.reserveMail(r, mailRequested, email, u.ID)
	if send {
		c.UserID = u.ID
	}
	if u == nil || send {
		if err := s.store.PutLoginCode(ctx, c, ec.TTL.D(), ml.TTL.D()); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
	}
	if send {
		s.audit(r, store.AuditEvent{Event: "email_code_sent", ClientID: ix.Params.ClientID, UserID: u.ID})
		m := s.mailText(r, u)
		l := letter{
			text:     m,
			Subject:  m.T("mail.email_code.subject"),
			Intro:    m.T("mail.email_code.intro", "code", code),
			Note:     m.T("mail.email_code.note", "duration", m.duration(ec.TTL.D())),
			ValidFor: ec.TTL.D(),
		}
		if link != "" {
			l.Intro = m.T("mail.email_code.intro_link", "code", code)
			l.Action = m.T("mail.email_code.action")
			l.Link = s.link("email-login", link)
			l.Note = m.T("mail.email_code.note_link", "duration", m.duration(min(ec.TTL.D(), ml.TTL.D())))
			l.ValidFor = max(ec.TTL.D(), ml.TTL.D())
		}
		s.deliverMail(email, l)
	}
	writeJSON(w, http.StatusOK, apiEmailCodeStep{Stage: "email_code", Link: ml.Enabled})
}

// apiEmailCodeVerify signs in with the code from the email.
func (s *Server) apiEmailCodeVerify(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().EmailSignIn() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	ix, ok := s.loginInteraction(w, r)
	if !ok {
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	keys := captchaKeys(r, "")
	wrong := func(u *store.User) {
		ev := store.AuditEvent{Event: "login_failed", ClientID: ix.Params.ClientID, Detail: map[string]any{"method": "email_code", "reason": "code"}}
		if u != nil {
			ev.UserID = u.ID
			s.failed(r, u, store.ThrottlePassword)
		}
		s.audit(r, ev)
		s.captchaFailure(ctx, config.CaptchaEmailCode, keys)
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_code"})
	}
	c, err := s.store.TryLoginCode(ctx, codeKeyEmail+ix.IDHash, maxCodeAttempts)
	if err != nil {
		wrong(nil)
		return
	}
	var u *store.User
	if c.UserID != "" {
		if u, err = s.store.User(ctx, c.UserID); err != nil {
			u = nil
		}
	}
	// A guess counts against the account like a password guess (per network, and toward
	// the lockout), before it is checked.
	if u == nil || !s.attempt(r, u.ID, "") || !s.codeMatches(c, body.Code) {
		wrong(u)
		return
	}
	if used, err := s.store.UseLoginCode(ctx, c.Key); err != nil || !used {
		wrong(u)
		return
	}
	s.emailSignedIn(w, r, ix, u, "otp email")
}

// emailSignedIn finishes a sign-in by email (code or link): a second step when the account
// has one, otherwise the sign-in itself. For a link, only the interaction's hash is known
// (the request names no interaction), and the answer says where to go next.
func (s *Server) emailSignedIn(w http.ResponseWriter, r *http.Request, ix *store.Interaction, u *store.User, amr string) {
	ctx := r.Context()
	if u.Disabled || !u.EmailVerified {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	// The address alone doesn't skip a second step the account has.
	if methods, enrolled := s.secondFactors(ctx, u); enrolled {
		methods = without(methods, factorEmail)
		pending, ixID := ix, ""
		if r.PathValue("id") == "" { // a link: carry on in a new interaction this page can name
			nid, nix, err := s.store.CreateInteraction(ctx, ix.Kind, ix.Params, ix.BrowserHash, s.cfg().Tokens.InteractionTTL.D())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
				return
			}
			s.store.CompleteInteraction(ctx, ix.IDHash)
			ixID, pending = nid, nix
		}
		if err := s.store.SetInteractionPending(ctx, pending.IDHash, u.ID, amr); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		if ixID != "" {
			writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.loginURL(ixID)})
			return
		}
		writeJSON(w, http.StatusOK, apiLoginStep{Stage: "mfa", Methods: methods})
		return
	}
	s.store.LoginSucceeded(ctx, u.ID)
	if r.PathValue("id") == "" {
		target, err := s.finishLogin(w, r, "", ix, u, "email", amr)
		if errors.Is(err, errLoginRefused) {
			writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		writeJSON(w, http.StatusOK, apiRedirect{Redirect: target})
		return
	}
	s.loginDone(w, r, ix, u, "email", amr)
}

// apiEmailLogin signs in with the link from the email, in the browser that asked for it.
// Anywhere else (a phone's mail app, a mail scanner, someone the email was forwarded to) it
// signs nobody in and keeps working: the page says to open it in that browser, or to type
// the code there. So a link someone tricked the owner into asking for can't sign them in.
func (s *Server) apiEmailLogin(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	if !s.cfg().EmailSignIn() || !s.cfg().Local.MagicLink.Enabled {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	c, err := s.store.LoginCodeByLink(ctx, store.Hash(body.Token))
	if err != nil || c.UserID == "" || !strings.HasPrefix(c.Key, codeKeyEmail) {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	ix, err := s.store.PendingInteractionByHash(ctx, strings.TrimPrefix(c.Key, codeKeyEmail))
	if err != nil || ix.UserID != "" || ix.PendingUserID != "" || (ix.Kind != "authorize" && ix.Kind != "account" && ix.Kind != "device" && ix.Kind != "saml") {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	if ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		writeJSON(w, http.StatusOK, apiLoginStep{Stage: "other_browser"})
		return
	}
	u, err := s.store.User(ctx, c.UserID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	if used, err := s.store.UseLoginCode(ctx, c.Key); err != nil || !used {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	s.emailSignedIn(w, r, ix, u, "email")
}

// ---- a code as the second step ------------------------------------------------------------

// apiMFASend sends the code for a second step by email or text message.
func (s *Server) apiMFASend(w http.ResponseWriter, r *http.Request) {
	ix, ok := s.loginInteraction(w, r)
	if !ok {
		return
	}
	if ix.PendingUserID == "" {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	var body struct {
		Method string `json:"method"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	u, err := s.store.User(ctx, ix.PendingUserID)
	if err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	methods := s.offeredFactors(ctx, ix, u)
	if !slices.Contains(methods, body.Method) || (body.Method != factorEmail && body.Method != factorSMS) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_request"})
		return
	}
	key := codeKeyMFA + body.Method + ":" + ix.IDHash
	switch body.Method {
	case factorEmail:
		ttl := s.cfg().Local.EmailCode.TTL.D()
		if !s.reserveMail(r, mailRequested, u.Email, u.ID) {
			writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
			return
		}
		code := newDigits(s.cfg().Local.EmailCode.Length)
		if err := s.store.PutLoginCode(ctx, &store.LoginCode{Key: key, UserID: u.ID, Target: u.Email, CodeHash: s.codeHash(key, code)}, ttl, 0); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		m := s.mailText(r, u)
		s.deliverMail(u.Email, letter{
			text:     m,
			Subject:  m.T("mail.mfa_code.subject"),
			Intro:    m.T("mail.mfa_code.intro", "code", code),
			Note:     m.T("mail.mfa_code.note", "duration", m.duration(ttl)),
			ValidFor: ttl,
		})
	case factorSMS:
		if !s.sendSMSCode(w, r, key, u, userPhone(u), "mfa") {
			return
		}
	}
	writeJSON(w, http.StatusOK, apiCodeSent{Sent: true})
}

// apiCodeSent answers a request for a code.
type apiCodeSent struct {
	Sent bool `json:"sent"`
}

// checkSentCode checks the code for a second step sent by email or text message.
func (s *Server) checkSentCode(r *http.Request, ix *store.Interaction, u *store.User, method, typed string) bool {
	_, ok := s.checkCode(r.Context(), codeKeyMFA+method+":"+ix.IDHash, u.ID, typed)
	return ok
}

func without(list []string, v string) []string {
	out := []string{}
	for _, x := range list {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
