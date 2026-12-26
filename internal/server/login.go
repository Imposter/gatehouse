package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/otp"
	"github.com/Imposter/gatehouse/internal/password"
	"github.com/Imposter/gatehouse/internal/store"
)

// ---- finishing a sign-in, whatever the method -------------------------------------------

var errLoginRefused = errors.New("login refused")

// finishLogin starts a fresh session for user and returns where the browser goes next:
// back into the authorization request (via /resume), or to the account page. method is
// the upstream ID, "local" or "passkey"; amr lists RFC 8176 method references.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, ixID string, ix *store.Interaction, user *store.User, method, amr string) (string, error) {
	ctx := r.Context()
	if user.Disabled {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: ix.Params.ClientID, UserID: user.ID, Detail: map[string]any{"reason": "disabled"}})
		return "", errLoginRefused
	}
	// A new sign-in always gets a new session (no fixation); the old one ends.
	sid, sess, err := s.store.CreateSession(ctx, user.ID, method, amr, r.UserAgent(), ipFrom(ctx), s.cfg().Tokens.SessionMax.D())
	if err != nil {
		return "", err
	}
	if old := s.cookieValue(r, cookieSession); old != "" {
		oldHash := store.Hash(old)
		// The same user signing in again (to confirm it's them, say) stays signed in to the
		// clients the old session signed them in to: those move to the new session. Anyone
		// else's clients are sent a back-channel logout.
		if prev, err := s.store.SessionByHash(ctx, oldHash); err == nil && prev.UserID == user.ID {
			if err := s.store.MoveRPSessions(ctx, oldHash, sess.IDHash); err != nil {
				s.dbWarn("clients of the replaced session not moved", err)
			}
		}
		s.store.RevokeSession(ctx, oldHash, "")
		s.deliveries.poke()
	}
	s.setCookie(w, cookieSession, sid, s.cfg().Tokens.SessionMax.D())
	s.recordLogin(r, ix, user, method, amr)

	switch ix.Kind {
	case "authorize", "device", "saml":
		// The browser continues at /resume with an interaction ID it knows. (After an
		// upstream callback only the old interaction's hash is known, so a new one is made.)
		if ixID == "" {
			nid, nix, err := s.store.CreateInteraction(ctx, ix.Kind, ix.Params, ix.BrowserHash, s.cfg().Tokens.InteractionTTL.D())
			if err != nil {
				return "", err
			}
			s.store.CompleteInteraction(ctx, ix.IDHash)
			ixID, ix = nid, nix
		}
		if err := s.store.SetInteractionUser(ctx, ix.IDHash, user.ID, sess.IDHash); err != nil {
			return "", err
		}
		return s.cfg().URL("/resume?" + url.Values{"interaction": {ixID}}.Encode()), nil
	default: // account (including re-authentication for a sensitive change)
		s.store.CompleteInteraction(ctx, ix.IDHash)
		if ix.Params.ConfirmEmail != "" {
			// Back to the confirmation page, which shows who signed in and confirms on a
			// click. The browser keeps the link's token; this records the sign-in.
			// The record names this session: another session of the account can't use it.
			// (The sign-in has happened either way; without the record the page just asks
			// for a sign-in again.)
			if err := s.store.PutChallenge(ctx, confirmKey(ix.Params.ConfirmEmail), user.ID, "confirm_link", []byte(sess.IDHash), 10*time.Minute); err != nil {
				s.log.Error("recording a sign-in from an email link", "err", err)
				return s.uiURL("account", nil), nil
			}
			return s.uiURL("verify", nil), nil
		}
		if ix.Params.ReturnTo == "admin" {
			return s.cfg().URL("/admin/"), nil
		}
		return s.uiURL("account", nil), nil
	}
}

// recordLogin records that user signed in, once the sign-in has a session.
func (s *Server) recordLogin(r *http.Request, ix *store.Interaction, user *store.User, method, amr string) {
	// This network is now known: guesses from elsewhere can't pause the account for it.
	f := strings.Fields(amr)
	usedCode := slices.Contains(f, "mfa") && slices.Contains(f, "pwd") && !slices.Contains(f, "hwk") // TOTP or a recovery code
	s.store.SignedInFrom(r.Context(), user.ID, clientnet.Source(ipFrom(r.Context())), slices.Contains(f, "pwd"), usedCode)
	detail := map[string]any{"method": method, "amr": amr}
	if ix.Kind == kindInApp {
		detail["in_app"] = true
		if a := ix.Params.Attestation; a != "" {
			detail["attestation"] = a
		}
	}
	s.audit(r, store.AuditEvent{Event: "login", ClientID: ix.Params.ClientID, UserID: user.ID, Detail: detail})
}

// handleResume continues an authorization request once the user has signed in.
func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("interaction")
	ix, err := s.store.PendingInteraction(r.Context(), id)
	if err != nil || (ix.Kind != "authorize" && ix.Kind != "device" && ix.Kind != "saml") || ix.UserID == "" {
		s.refuseSignIn(w, r, "expired", "", "no sign-in in progress with this interaction (expired, finished, or never started)")
		return
	}
	if ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		s.refuseSignIn(w, r, "wrong_browser", ix.Params.ClientID, "the sign-in was started in another browser")
		return
	}
	sess, user := s.currentSession(r)
	if sess == nil || sess.IDHash != ix.SessionHash || user.ID != ix.UserID {
		s.refuseSignIn(w, r, "expired", ix.Params.ClientID, "the session that signed in has ended or changed")
		return
	}
	if ix.Kind == "saml" {
		s.proceedSAML(w, r, id, ix, user, sess, false)
		return
	}
	cl, err := s.resolveClient(r.Context(), ix.Params.ClientID)
	if err != nil {
		s.refuseSignIn(w, r, "invalid_client", ix.Params.ClientID, "after sign-in: "+refusalReason(err))
		return
	}
	if ix.Kind == "device" {
		if sess.ImpersonatorID != "" { // a device's tokens would not say who signed in
			s.refuseSignIn(w, r, "impersonating", cl.ID, "a device can't be approved while impersonating")
			return
		}
		s.proceedDevice(w, r, id, ix, cl, user, sess)
		return
	}
	s.proceed(w, r, id, ix, cl, user, sess)
}

// loginInteraction loads the interaction for a sign-in API call and checks its CSRF token.
func (s *Server) loginInteraction(w http.ResponseWriter, r *http.Request) (*store.Interaction, bool) {
	ix, ok := s.interaction(w, r)
	if !ok {
		return nil, false
	}
	if !s.checkCSRF(r, ix.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return nil, false
	}
	if ix.UserID != "" || (ix.Kind != "authorize" && ix.Kind != "account" && ix.Kind != "device" && ix.Kind != "saml") {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return nil, false
	}
	return ix, true
}

// loginDone answers a sign-in API call that finished the login.
func (s *Server) loginDone(w http.ResponseWriter, r *http.Request, ix *store.Interaction, user *store.User, method, amr string) {
	target, err := s.finishLogin(w, r, r.PathValue("id"), ix, user, method, amr)
	if errors.Is(err, errLoginRefused) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: target})
}

// ---- password sign-in ---------------------------------------------------------------------

func (s *Server) apiPasswordLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().LocalEnabled() && !s.cfg().DirectoryPasswords() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	ix, ok := s.loginInteraction(w, r)
	if !ok {
		return
	}
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Captcha  string `json:"captcha"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	s.writeStep(w, r, ix, s.passwordStep(r, ix, body.Email, body.Password, body.Captcha))
}

// passwordStep checks a password: a directory's, or a local account's.
func (s *Server) passwordStep(r *http.Request, ix *store.Interaction, email, pw, captchaToken string) signInStep {
	ctx := r.Context()
	// An address at an organization's domain signs in through the organization's provider
	// (home realm discovery): the browser is sent there, and no password is checked.
	if provider := s.homeRealm(ctx, email); provider != "" {
		return signInStep{provider: provider}
	}
	keys := captchaKeys(r, email)
	if st := s.captchaStep(r, config.CaptchaPasswordLogin, captchaToken, captchaBinding(ix), keys); st != nil {
		return *st
	}
	// A directory (ldap) that has an entry for the username answers for it: its password
	// is the directory's, and a local account doesn't shadow it.
	if s.cfg().DirectoryPasswords() {
		if st, ok := s.directoryLogin(r, ix, email, pw, keys); ok {
			return st
		}
	}
	// The hash slot comes first, so a request turned away for lack of one has counted
	// nothing, and is given back right after the hash. A paused account answers exactly
	// like a wrong password (and costs the same), so the answer doesn't reveal which
	// addresses have accounts.
	release, err := password.Acquire(ctx, ipFrom(ctx))
	if err != nil {
		return signInStep{status: http.StatusTooManyRequests, err: "rate_limited", busy: true}
	}
	reason := ""
	login, err := s.store.PasswordLogin(ctx, email)
	if !s.cfg().LocalEnabled() {
		login, err = nil, store.ErrNotFound // only the directories sign in with a password
	}
	switch {
	case err != nil:
		password.Matches(password.DummyHash, pw)
		reason = "no_account"
	case !s.attempt(r, login.User.ID, login.User.Email):
		password.Matches(password.DummyHash, pw)
		reason = "locked"
	case !password.Matches(login.Hash, pw):
		reason = "password"
	}
	release()
	if reason != "" {
		ev := store.AuditEvent{Event: "login_failed", ClientID: ix.Params.ClientID, Detail: map[string]any{"method": "local", "reason": reason}}
		if login != nil {
			ev.UserID = login.User.ID
			if reason == "password" {
				s.wrongPassword(r, login.User)
			}
		}
		s.audit(r, ev)
		s.captchaFailure(ctx, config.CaptchaPasswordLogin, keys)
		return refuseStep(http.StatusUnauthorized, "invalid_credentials")
	}
	u := login.User
	if u.Disabled {
		return refuseStep(http.StatusForbidden, "access_denied")
	}
	if s.scimManaged(ctx, u.ID) {
		// A password set before scim.local_passwords was turned off: the provider signs the
		// account in now. (Said only to someone who knows the password.)
		s.audit(r, store.AuditEvent{Event: "login_failed", ClientID: ix.Params.ClientID, UserID: u.ID, Detail: map[string]any{"method": "local", "reason": "provisioned_account"}})
		return refuseStep(http.StatusForbidden, "provisioned_account")
	}
	if s.cfg().RequireVerifiedEmail() && !u.EmailVerified {
		s.sendVerification(r, u, u.Email)
		return signInStep{next: apiLoginStep{Stage: "check_email", Reason: "unverified"}}
	}
	if methods, enrolled := s.secondFactors(ctx, u); enrolled {
		// The guess counters stay until the second factor is right too, so knowing the
		// password doesn't buy unlimited code guesses.
		return s.secondStep(r, ix, u, "pwd", methods)
	}
	s.store.LoginSucceeded(ctx, u.ID)
	return stepDone(u, "local", "pwd")
}

// apiMFA checks the second factor after a password: a TOTP code or a recovery code.
func (s *Server) apiMFA(w http.ResponseWriter, r *http.Request) {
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
		Code   string `json:"code"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	s.writeStep(w, r, ix, s.codeStep(r, ix, body.Method, body.Code))
}

// codeStep checks the code of a second step: an authenticator app's, a recovery code, or
// one sent by email or text message.
func (s *Server) codeStep(r *http.Request, ix *store.Interaction, method, code string) signInStep {
	ctx := r.Context()
	u, err := s.pendingUser(r, ix)
	if err != nil {
		return stepExpired()
	}
	if !s.attemptCode(r, u) {
		return refuseStep(http.StatusTooManyRequests, "locked")
	}
	ok := false
	if slices.Contains(s.offeredFactors(ctx, ix, u), method) {
		switch method {
		case factorTOTP:
			ok = s.checkTOTP(ctx, u.ID, code)
		case factorRecovery:
			if ok, _ = s.store.UseRecoveryCode(ctx, u.ID, store.Hash(otp.NormalizeRecoveryCode(code))); ok {
				s.audit(r, store.AuditEvent{Event: "recovery_code_used", UserID: u.ID})
			}
		case factorEmail, factorSMS:
			ok = s.checkSentCode(r, ix, u, method, code)
		}
	}
	if !ok {
		s.audit(r, store.AuditEvent{Event: "login_failed", UserID: u.ID, Detail: map[string]any{"method": method, "reason": "second_factor"}})
		s.failed(r, u, store.ThrottleCode)
		return refuseStep(http.StatusUnauthorized, "invalid_code")
	}
	s.store.LoginSucceeded(ctx, u.ID)
	return stepDone(u, s.pendingMethod(ix), joinAMR(ix.PendingAMR, factorAMR(method)))
}

// pendingMethod is the session's sign-in method for an interaction waiting for its second
// step: how its first step was taken.
func (s *Server) pendingMethod(ix *store.Interaction) string {
	if su := ix.Params.StepUp; su != nil && su.Method != "" {
		return su.Method
	}
	switch f := strings.Fields(ix.PendingAMR); {
	case slices.Contains(f, "pwd") && ix.UpstreamID != "" && s.cfg().LDAPProvider(ix.UpstreamID) != nil:
		return ix.UpstreamID // a directory's password
	case slices.Contains(f, "pwd"):
		return "local"
	case slices.Contains(f, "email"):
		return "email"
	case slices.Contains(f, "hwk"):
		return "passkey"
	case ix.UpstreamID != "":
		return ix.UpstreamID
	}
	return "local"
}

func (s *Server) checkTOTP(ctx context.Context, userID, code string) bool {
	sealed, err := s.store.TOTPSecret(ctx, userID)
	if err != nil {
		return false
	}
	secret, err := s.box.Open(sealed, "totp:"+userID)
	if err != nil {
		return false
	}
	step := otp.Match(secret, code, time.Now())
	if step == 0 {
		return false
	}
	ok, _ := s.store.UseTOTPStep(ctx, userID, step) // each code works once
	return ok
}

// ---- passkey sign-in (alone, or as the second factor) -------------------------------------

func (s *Server) apiPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().PasskeysEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	ix, ok := s.loginInteraction(w, r)
	if !ok {
		return
	}
	s.writeStep(w, r, ix, s.passkeyBeginStep(r, ix, s.webauthn))
}

// passkeyBeginStep starts a passkey sign-in, or the second step with one of the pending
// user's: next is the options for the authenticator. wa says which origins may answer.
func (s *Server) passkeyBeginStep(r *http.Request, ix *store.Interaction, wa *webauthn.WebAuthn) signInStep {
	var user *store.User
	if ix.PendingUserID != "" {
		u, err := s.pendingUser(r, ix)
		if err != nil {
			return stepExpired()
		}
		user = u
	}
	opts, err := s.passkeyLoginOptions(r.Context(), wa, "ix:"+ix.IDHash, user)
	if err != nil {
		return refuseStep(http.StatusBadRequest, "no_passkey")
	}
	return signInStep{next: opts}
}

func (s *Server) apiPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().PasskeysEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	ix, ok := s.loginInteraction(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_request"})
		return
	}
	s.writeStep(w, r, ix, s.passkeyFinishStep(r, ix, s.webauthn, body))
}

// passkeyFinishStep checks a passkey's answer (the credential as JSON) to passkeyBeginStep's
// options.
func (s *Server) passkeyFinishStep(r *http.Request, ix *store.Interaction, wa *webauthn.WebAuthn, credential []byte) signInStep {
	ctx := r.Context()
	var pending *store.User
	if ix.PendingUserID != "" {
		var err error
		if pending, err = s.pendingUser(r, ix); err != nil {
			return stepExpired()
		}
	}
	u, err := s.finishPasskeyLogin(ctx, wa, "ix:"+ix.IDHash, pending, credential)
	if err != nil {
		s.log.Info("passkey sign-in refused", "err", err)
		s.audit(r, store.AuditEvent{Event: "login_failed", ClientID: ix.Params.ClientID, Detail: map[string]any{"method": "passkey"}})
		return refuseStep(http.StatusUnauthorized, "passkey_failed")
	}
	s.store.LoginSucceeded(ctx, u.ID)
	if pending != nil {
		return stepDone(u, s.pendingMethod(ix), joinAMR(ix.PendingAMR, factorAMR(factorPasskey)))
	}
	return stepDone(u, "passkey", "hwk user mfa")
}

// ---- sign-up ------------------------------------------------------------------------------

func (s *Server) apiSignup(w http.ResponseWriter, r *http.Request) {
	ix, ok := s.loginInteraction(w, r)
	if !ok {
		return
	}
	var body struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
		Captcha  string `json:"captcha"`
		// Attributes are values of the attributes the form asks for.
		Attributes Attributes `json:"attributes"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if provider := s.homeRealm(r.Context(), body.Email); provider != "" {
		writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.providerURL(provider, r.PathValue("id"))})
		return
	}
	attrs, aerr := s.signupAttributes(body.Attributes)
	if aerr != nil {
		writeDirectoryError(w, aerr)
		return
	}
	// Every sign-up counts toward a captcha in after_failures mode: each makes an account
	// and sends an email.
	keys := captchaKeys(r, "")
	if !s.checkCaptcha(w, r, config.CaptchaSignup, body.Captcha, captchaBinding(ix), keys) {
		return
	}
	s.captchaFailure(r.Context(), config.CaptchaSignup, keys)
	email := strings.ToLower(strings.TrimSpace(body.Email))
	name := strings.TrimSpace(body.Name)
	if !mail.ValidAddress(email) || len(name) > 128 {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_email"})
		return
	}
	if !s.cfg().SignupAllowed(email) {
		code := "signup_closed"
		if s.cfg().Local.Signup == config.SignupDomains {
			code = "domain_not_allowed"
		}
		writeJSON(w, http.StatusForbidden, apiError{Error: code})
		return
	}
	if code := s.checkNewPassword(r.Context(), body.Password, password.Owner{Email: email, Name: name}); code != "" {
		refusePassword(w, code)
		return
	}
	ctx := r.Context()
	hash, err := password.Hash(ctx, ipFrom(ctx), body.Password) // before the uniqueness check: same cost either way
	if err != nil {
		writeBusy(w)
		return
	}
	u, err := s.store.CreateLocalUser(ctx, email, name, false)
	if errors.Is(err, store.ErrConflict) {
		if s.mailer != nil {
			// Don't reveal that the address has an account: tell its owner instead.
			// The page's language, not the account's: looking the account up would make this
			// path slower than the one for a new address.
			m := s.mailText(r, nil)
			s.sendMail(r, mailUnsolicited, email, letter{
				text:    m,
				Subject: m.T("mail.account_exists.subject"),
				Intro:   m.T("mail.account_exists.intro"),
				Action:  m.T("mail.account_exists.action"),
				Link:    s.cfg().URL("/ui/forgot"),
				Note:    m.T("mail.account_exists.note"),
			})
			writeJSON(w, http.StatusOK, apiLoginStep{Stage: "check_email"})
			return
		}
		writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if err := s.store.SetPassword(ctx, u.ID, hash); err != nil {
		s.store.DeleteUser(ctx, u.ID)
		writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
		return
	}
	if len(attrs) > 0 {
		if err := s.store.SetUserAttributes(ctx, u.ID, attrs, nil); err != nil {
			s.store.DeleteUser(ctx, u.ID)
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
	}
	s.audit(r, store.AuditEvent{Event: "signup", ClientID: ix.Params.ClientID, UserID: u.ID})
	if s.mailer != nil {
		s.sendVerification(r, u, email)
	}
	if s.cfg().RequireVerifiedEmail() {
		writeJSON(w, http.StatusOK, apiLoginStep{Stage: "check_email"})
		return
	}
	s.store.LoginSucceeded(ctx, u.ID) // signed in: never pruned as unusable
	s.loginDone(w, r, ix, u, "local", "pwd")
}
