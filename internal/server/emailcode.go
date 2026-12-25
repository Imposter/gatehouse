package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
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
//
// With local.email_code.signup, someone new who may sign up (local.signup) is sent a code as
// well, and the account is made, with the address confirmed and no password, once that code
// (or link) comes back: until then nothing exists that could claim or block the address. The
// page's answers stay the same for every address, whoever is sent something.

const (
	codeKeyEmail = "email:" // + interaction hash: a sign-in code (and link)
	codeKeyMFA   = "mfa:"   // + method, ":" and interaction hash: a second step by email or text message
	codeKeyPhone = "phone:" // + user ID: confirming a phone number added on the account page
)

// emailAnswerTime is how long the answers that must not tell whether an address has an
// account take at least: asking for a code, and a wrong one. The work behind them differs a
// little (an account's guess counters, an email to queue), and this covers it.
const emailAnswerTime = 300 * time.Millisecond

// evenly waits until emailAnswerTime after start.
func evenly(ctx context.Context, start time.Time) {
	select {
	case <-ctx.Done():
	case <-time.After(time.Until(start.Add(emailAnswerTime))):
	}
}

// signsInByEmail reports whether an emailed code signs u in: such an account needs no
// password, provider or passkey to be reached.
func (s *Server) signsInByEmail(ctx context.Context, u *store.User) bool {
	if !s.cfg().EmailSignIn() || s.mailer == nil || u.Email == "" || !u.EmailVerified || u.Disabled {
		return false
	}
	owner, err := s.emailCodeAccount(ctx, u.Email)
	return err == nil && owner != nil && owner.ID == u.ID
}

// emailCodeAccount is the account a code to this address signs in to, or nil.
func (s *Server) emailCodeAccount(ctx context.Context, email string) (*store.User, error) {
	u, err := s.store.UserByVerifiedEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.cfg().SCIM.LinkUpstream != "" && s.scimManaged(ctx, u.ID) {
		// A provisioned account that signs in through the provider (scim.link_upstream) gets
		// no code, as if it had no account: a code would get around the provider's policy.
		return nil, nil
	}
	return u, nil
}

// apiEmailCodeStep answers a request for a sign-in code: the code page, and whether the
// email has a link too.
type apiEmailCodeStep struct {
	Stage string `json:"stage"` // email_code
	Link  bool   `json:"link"`
}

// apiEmailCode sends a sign-in code (and link) to the address, if it has an account or may
// sign up with one.
func (s *Server) apiEmailCode(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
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
	if !mail.ValidAddress(email) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_email"})
		return
	}
	ctx := r.Context()
	signup := s.offersEmailSignup(ix)
	if signup {
		// Someone new at an organization's domain signs up through its provider, as with a
		// password. Everyone at the domain is sent there: the answer goes by the domain alone.
		if to := s.homeRealm(ctx, email, r.PathValue("id")); to != "" {
			writeJSON(w, http.StatusOK, apiRedirect{Redirect: to})
			return
		}
	}
	keys, flow := captchaKeys(r, email), s.emailCodeCaptcha(ix)
	if !s.checkCaptcha(w, r, flow, body.Captcha, captchaBinding(ix), keys) {
		return
	}
	s.captchaFailure(ctx, flow, keys) // every request sends an email
	u, err := s.emailCodeAccount(ctx, email)
	newcomer := false
	if err == nil && u == nil && signup && s.cfg().SignupAllowed(email) {
		newcomer, err = s.store.CanSignUpWithEmail(ctx, email)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	userID := ""
	if u != nil {
		userID = u.ID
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
	mailed := u != nil || newcomer
	send := mailed && s.reserveMail(r, mailRequested, email, userID)
	if send {
		c.UserID, c.Signup = userID, newcomer
	}
	if !mailed || send {
		if err := s.store.PutLoginCode(ctx, c, ec.TTL.D(), ml.TTL.D()); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
	}
	if send {
		ev := store.AuditEvent{Event: "email_code_sent", ClientID: ix.Params.ClientID, UserID: userID}
		words := "mail.email_code."
		if newcomer {
			ev.Detail = map[string]any{"signup": true}
			words = "mail.signup_code."
		}
		s.audit(r, ev)
		m := s.mailText(r, u)
		l := letter{
			text:     m,
			Subject:  m.T(words + "subject"),
			Intro:    m.T(words+"intro", "code", code),
			Note:     m.T(words+"note", "duration", m.duration(ec.TTL.D())),
			ValidFor: ec.TTL.D(),
		}
		if link != "" {
			l.Intro = m.T(words+"intro_link", "code", code)
			l.Action = m.T(words + "action")
			l.Link = s.link("email-login", link)
			l.Note = m.T(words+"note_link", "duration", m.duration(min(ec.TTL.D(), ml.TTL.D())))
			l.ValidFor = max(ec.TTL.D(), ml.TTL.D())
		}
		s.deliverMail(email, l)
	}
	evenly(ctx, start)
	writeJSON(w, http.StatusOK, apiEmailCodeStep{Stage: "email_code", Link: ml.Enabled})
}

// apiEmailCodeVerify signs in (or up) with the code from the email.
func (s *Server) apiEmailCodeVerify(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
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
		s.captchaFailure(ctx, s.emailCodeCaptcha(ix), keys)
		evenly(ctx, start)
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_code"})
	}
	c, err := s.store.TryLoginCode(ctx, codeKeyEmail+ix.IDHash, maxCodeAttempts)
	if err != nil {
		wrong(nil)
		return
	}
	if c.Signup {
		// There is no account to count the guess against yet: it counts against the address.
		if !s.signupGuess(r, c.Target) || !s.codeMatches(c, body.Code) {
			wrong(nil)
			return
		}
		if used, err := s.store.UseLoginCode(ctx, c.Key); err != nil || !used {
			wrong(nil)
			return
		}
		s.emailSignedUp(w, r, ix, c, "otp email")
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

// ---- signing up with a code ----------------------------------------------------------------

// offersEmailSignup reports whether someone new can sign up with a code in this sign-in: not
// where a signed-in person confirms it's them, or takes a second step.
func (s *Server) offersEmailSignup(ix *store.Interaction) bool {
	reauth := ix.Kind == "account" && hasPrompt(&ix.Params, "login")
	return s.cfg().EmailSignup() && s.mailer != nil && !reauth && ix.PendingUserID == ""
}

// emailCodeCaptcha is the captcha flow that guards asking for a code: email_code, or signup
// where only that is guarded and the code may make an account (whoever asks: which addresses
// have accounts must not show).
func (s *Server) emailCodeCaptcha(ix *store.Interaction) string {
	if s.offersEmailSignup(ix) && !s.cfg().Captcha.Guards(config.CaptchaEmailCode) {
		return config.CaptchaSignup
	}
	return config.CaptchaEmailCode
}

// The counters of guesses at sign-up codes (see signupGuess).
const (
	countSignupCode    = "signup_code"
	countSignupLockout = "signup_lockout"
)

// signupGuess reserves one guess at a sign-up code sent to email, before it is checked, with
// the limits an account's guesses have: max_failed_logins for the address from one network
// and accountWideFactor times that from everywhere, within the lockout time, and the account
// lockout's max_failures when it is on. The counts are kept like the captcha's (in memory,
// or in Redis), since there is no account to keep them with.
func (s *Server) signupGuess(r *http.Request, email string) bool {
	ctx := r.Context()
	guess := func(counter, key string, max int, window time.Duration) bool {
		s.countFailure(ctx, counter, key, window)
		return s.failureCount(ctx, counter, key, window) <= float64(max)
	}
	l, lo := &s.cfg().Local, &s.cfg().Lockout
	ok := guess(countSignupCode, email+"\x00"+clientnet.Source(ipFrom(ctx)), l.MaxFailedLogins, l.Lockout.D())
	ok = guess(countSignupCode, email, accountWideFactor*l.MaxFailedLogins, l.Lockout.D()) && ok
	if lo.Enabled() {
		ok = guess(countSignupLockout, email, lo.MaxFailures, max(lo.Window.D(), lo.Duration.D())) && ok
	}
	return ok
}

// emailSignedUp makes the account of someone who proved their address with a sign-up code or
// link, and signs them in. If the address got a confirmed account since the code was sent
// (they finished signing up in another tab, say), it signs in to that one, as a sign-in code
// would.
func (s *Server) emailSignedUp(w http.ResponseWriter, r *http.Request, ix *store.Interaction, c *store.LoginCode, amr string) {
	ctx := r.Context()
	if !s.offersEmailSignup(ix) || !s.cfg().SignupAllowed(c.Target) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "signup_closed"}) // turned off meanwhile
		return
	}
	up, err := s.store.SignUpWithEmail(ctx, c.Target)
	if errors.Is(err, store.ErrConflict) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	if err != nil {
		s.log.Error("signing up with an emailed code", "err", err)
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	for _, id := range up.Dropped {
		s.audit(r, store.AuditEvent{Event: "account_deleted", UserID: id, Detail: map[string]any{"by": "address_owner"}})
	}
	switch u := up.User; {
	case up.Created:
		s.audit(r, store.AuditEvent{Event: "signup", ClientID: ix.Params.ClientID, UserID: u.ID, Detail: map[string]any{"method": "email"}})
	case up.Claimed:
		s.audit(r, store.AuditEvent{Event: "email_verified", ClientID: ix.Params.ClientID, UserID: u.ID, Detail: map[string]any{"kind": "signup_code"}})
	case !s.signsInByEmail(ctx, u) || s.lockedOut(r, u.ID):
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	s.emailSignedIn(w, r, ix, up.User, amr)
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
	if err != nil || (c.UserID == "" && !c.Signup) || !strings.HasPrefix(c.Key, codeKeyEmail) {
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
	var u *store.User
	if !c.Signup {
		if u, err = s.store.User(ctx, c.UserID); err != nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
	}
	if used, err := s.store.UseLoginCode(ctx, c.Key); err != nil || !used {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	if c.Signup {
		s.emailSignedUp(w, r, ix, c, "email")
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
