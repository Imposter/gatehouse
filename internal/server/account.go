package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/mail"
	"github.com/Imposter/gatehouse/internal/otp"
	"github.com/Imposter/gatehouse/internal/password"
	"github.com/Imposter/gatehouse/internal/store"
)

// Self-service account management. Every change needs the session's CSRF token; the
// sensitive ones (password, email, factors, sign-ins, deletion) also need a recent
// sign-in, so an unattended browser can't be used to take the account over.

func (s *Server) issuerOrigin() string {
	u, _ := url.Parse(s.cfg().Issuer)
	return u.Scheme + "://" + u.Host
}

// accountChange loads the signed-in user for a state-changing account call.
func (s *Server) accountChange(w http.ResponseWriter, r *http.Request, recent bool) (*store.Session, *store.User, bool) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return nil, nil, false
	}
	if !s.checkCSRF(r, sess.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return nil, nil, false
	}
	// An impersonation never changes the user's security settings.
	if recent && s.impersonating(w, sess) {
		return nil, nil, false
	}
	if recent && !s.recentAuth(sess) {
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "reauth_required", LoginURL: s.cfg().URL("/account?reauth=1")})
		return nil, nil, false
	}
	return sess, user, true
}

// confirmedForNewSignIn refuses to add a sign-in method (an authenticator, a passkey, a
// linked provider) while the account's address is unconfirmed. Until then the account may
// be someone else's pre-registration of the address, and the owner's password reset would
// have to remove whatever was added (see apiSetPassword).
//
// Without email no address can be confirmed, and no reset link can reach anyone (admins hand
// them out), so the rule doesn't apply.
func (s *Server) confirmedForNewSignIn(w http.ResponseWriter, u *store.User) bool {
	if s.mailer != nil && u.Email != "" && !u.EmailVerified {
		writeJSON(w, http.StatusForbidden, apiError{Error: "email_unverified"})
		return false
	}
	return true
}

// apiResendVerification emails a new confirmation link for the account's address.
func (s *Server) apiResendVerification(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, false)
	if !ok {
		return
	}
	if user.Email != "" && !user.EmailVerified {
		s.sendVerification(r, user, user.Email)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) recentAuth(sess *store.Session) bool {
	return time.Since(time.Unix(sess.AuthTime, 0)) <= s.cfg().Account.ReauthWindow.D()
}

// keepsASignIn refuses to remove a user's last way to sign in.
func (s *Server) keepsASignIn(w http.ResponseWriter, r *http.Request, userID string) bool {
	if n, err := s.usableSignIns(r, userID); err != nil || n <= 1 {
		writeJSON(w, http.StatusConflict, apiError{Error: "last_sign_in_method"})
		return false
	}
	return true
}

type apiIdentity struct {
	ID          string `json:"id"`
	Upstream    string `json:"upstream"`
	Provider    string `json:"provider"`
	Email       string `json:"email,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	LastLoginAt int64  `json:"last_login_at"`
}

// apiSecurity is the account page's security section.
type apiSecurity struct {
	HasPassword bool `json:"has_password"`
	// EmailSignIn: an emailed code signs the user in.
	EmailSignIn       bool             `json:"email_sign_in"`
	TOTP              bool             `json:"totp"`
	Phone             string           `json:"phone,omitempty"`
	PhoneVerified     bool             `json:"phone_verified"`
	RecoveryCodesLeft int              `json:"recovery_codes_left"`
	Passkeys          []*store.Passkey `json:"passkeys"`
	Identities        []apiIdentity    `json:"identities"`
	Linkable          []apiProvider    `json:"linkable"`
	RecentAuth        bool             `json:"recent_auth"`
	ReauthURL         string           `json:"reauth_url"`
	AMR               []string         `json:"amr"`
	Features          accountFeatures  `json:"features"`
	PasswordMinLength int              `json:"password_min_length"`
	PasswordPolicy    password.Policy  `json:"password_policy"`
}

// accountFeatures are the account page's optional parts that this deployment offers.
type accountFeatures struct {
	Password bool `json:"password"`
	Passkeys bool `json:"passkeys"`
	Link     bool `json:"link"`
	Delete   bool `json:"delete"`
	Email    bool `json:"email"`
	// Phone: numbers can be added (sms is configured); SMS: a verified one is a second factor.
	Phone bool `json:"phone"`
	SMS   bool `json:"sms"`
}

// apiRecoveryCodes carries newly made recovery codes: always from the recovery codes
// endpoint, and from adding a first second factor when the account had none (nil: absent).
type apiRecoveryCodes struct {
	RecoveryCodes *[]string `json:"recovery_codes,omitempty"`
}

// apiPending answers an email change: pending until the new address is confirmed.
type apiPending struct {
	Pending bool `json:"pending"`
}

func (s *Server) accountSecurity(r *http.Request, sess *store.Session, user *store.User) apiSecurity {
	ctx := r.Context()
	_, pwErr := s.store.PasswordHash(ctx, user.ID)
	_, totpErr := s.store.TOTPSecret(ctx, user.ID)
	recovery, _ := s.store.RecoveryCodesLeft(ctx, user.ID)
	passkeys, _ := s.store.Passkeys(ctx, user.ID)
	ids, _ := s.store.Identities(ctx, user.ID)
	identities := []apiIdentity{}
	linked := map[string]bool{}
	for _, id := range ids {
		linked[id.Upstream] = true
		identities = append(identities, apiIdentity{ID: id.ID, Upstream: id.Upstream, Provider: s.signInName(id.Upstream), Email: id.Email, CreatedAt: id.CreatedAt, LastLoginAt: id.LastLoginAt})
	}
	linkable := []apiProvider{}
	if *s.cfg().Account.AllowLink {
		for _, up := range s.cfg().Upstreams {
			if !linked[up.ID] {
				linkable = append(linkable, apiProvider{ID: up.ID, Name: up.Name})
			}
		}
	}
	return apiSecurity{
		HasPassword:       pwErr == nil,
		EmailSignIn:       s.signsInByEmail(ctx, user),
		TOTP:              totpErr == nil,
		Phone:             user.Phone,
		PhoneVerified:     user.PhoneVerified,
		RecoveryCodesLeft: recovery,
		Passkeys:          passkeys,
		Identities:        identities,
		Linkable:          linkable,
		RecentAuth:        s.recentAuth(sess),
		ReauthURL:         s.cfg().URL("/account?reauth=1"),
		AMR:               strings.Fields(sess.AMR),
		Features: accountFeatures{
			Password: s.cfg().LocalEnabled() && s.passwordOwner(ctx, user.ID) == "",
			Passkeys: s.cfg().PasskeysEnabled(),
			Link:     *s.cfg().Account.AllowLink && len(s.cfg().Upstreams) > 0,
			Delete:   *s.cfg().Account.AllowDelete,
			Email:    s.mailer != nil,
			Phone:    s.cfg().SMSEnabled(),
			SMS:      s.cfg().SMSSecondFactor(),
		},
		PasswordMinLength: s.cfg().Local.PasswordMinLength,
		PasswordPolicy:    password.PolicyOf(s.cfg()),
	}
}

func (s *Server) apiUpdateProfile(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, false)
	if !ok {
		return
	}
	// Each member is changed only when present.
	var body struct {
		Name   *string `json:"name"`
		Locale *string `json:"locale"` // "" goes back to the browser's language
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if body.Locale != nil && *body.Locale != "" && !slices.Contains(s.offeredLocales(), *body.Locale) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_request"})
		return
	}
	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if len(name) > 128 || strings.ContainsAny(name, "\r\n\t") {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_name"})
			return
		}
		if err := s.store.UpdateName(r.Context(), user.ID, name); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
	}
	if body.Locale != nil {
		if err := s.store.SetLocale(r.Context(), user.ID, *body.Locale); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
	}
	s.audit(r, store.AuditEvent{Event: "profile_updated", UserID: user.ID})
	s.store.DropRequiredActions(r.Context(), user.ID, config.ActionUpdateProfile)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiChangeEmail(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Email string `json:"email"`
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
	if s.mailer != nil {
		// Changes once the new address is confirmed. A link is made only for mail that will
		// go out, so a refused request can't replace a link already sent.
		if !s.reserveMail(r, mailRequested, email, user.ID) {
			writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
			return
		}
		tok, err := s.store.CreateEmailToken(ctx, user.ID, "email_change", email, s.cfg().Local.LinkTTL.D())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		m := s.mailText(r, user)
		s.deliverMail(email, letter{
			text:     m,
			Subject:  m.T("mail.email_change.subject"),
			Intro:    m.T("mail.email_change.intro"),
			Action:   m.T("mail.email_change.action"),
			Link:     s.link("verify", tok),
			Note:     m.T("mail.email_change.note", "duration", m.duration(s.cfg().Local.LinkTTL.D())),
			ValidFor: s.cfg().Local.LinkTTL.D(),
		})
		s.audit(r, store.AuditEvent{Event: "email_change_requested", UserID: user.ID})
		writeJSON(w, http.StatusOK, apiPending{Pending: true})
		return
	}
	// No email: the address changes now, unverified (so it matches no domain rule).
	if err := s.store.SetEmail(ctx, user.ID, email, false); err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "email_changed", UserID: user.ID})
	writeJSON(w, http.StatusOK, apiPending{Pending: false})
}

// apiChangePassword sets or changes the password. Changing one needs the current password;
// adding the first one needs a recent sign-in.
func (s *Server) apiChangePassword(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().LocalEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	sess, user, ok := s.accountChange(w, r, false)
	if !ok || s.impersonating(w, sess) {
		return
	}
	if owner := s.passwordOwner(r.Context(), user.ID); owner != "" {
		writeJSON(w, http.StatusConflict, apiError{Error: owner}) // the directory or the provider owns the password
		return
	}
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	hash, err := s.store.PasswordHash(ctx, user.ID)
	switch {
	case err == nil:
		release, err := password.Acquire(ctx, ipFrom(ctx)) // before the guess is counted
		if err != nil {
			writeBusy(w)
			return
		}
		if !s.attempt(r, user.ID, user.Email) {
			release()
			writeJSON(w, http.StatusTooManyRequests, apiError{Error: "locked"})
			return
		}
		ok := password.Matches(hash, body.Current)
		release()
		if !ok {
			s.wrongPassword(r, user)
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_credentials"})
			return
		}
		s.store.AttemptSucceeded(ctx, user.ID)
	case errors.Is(err, store.ErrNotFound):
		if !s.recentAuth(sess) {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "reauth_required", LoginURL: s.cfg().URL("/account?reauth=1")})
			return
		}
		if user.Email == "" || !user.EmailVerified {
			writeJSON(w, http.StatusConflict, apiError{Error: "email_unverified"})
			return
		}
	default:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	if code := s.checkNewPassword(ctx, body.New, password.Owner{Email: user.Email, Name: user.Name}); code != "" {
		refusePassword(w, code)
		return
	}
	newHash, err := password.Hash(ctx, ipFrom(ctx), body.New)
	if err != nil {
		writeBusy(w)
		return
	}
	if err := s.store.SetPassword(ctx, user.ID, newHash); err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
		return
	}
	// Other devices and every app signed in with the old password have to sign in again.
	s.store.RevokeOtherSessions(ctx, user.ID, sess.IDHash)
	s.store.RevokeUserGrants(ctx, user.ID, "password_changed")
	s.deliveries.poke()
	s.audit(r, store.AuditEvent{Event: "password_changed", UserID: user.ID})
	s.store.DropRequiredActions(ctx, user.ID, config.ActionUpdatePassword)
	if user.Email != "" {
		m := s.mailText(r, user)
		s.sendMail(r, mailChange, user.Email, letter{
			text:    m,
			Subject: m.T("mail.password_changed.subject"),
			Intro:   m.T("mail.password_changed.intro"),
			Action:  m.T("mail.password_changed.action"),
			Link:    s.cfg().URL("/ui/forgot"),
			Note:    m.T("mail.password_changed.note"),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiRemovePassword(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok || !s.keepsASignIn(w, r, user.ID) {
		return
	}
	if _, err := s.store.PasswordHash(r.Context(), user.ID); err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	s.store.RemovePassword(r.Context(), user.ID)
	s.audit(r, store.AuditEvent{Event: "password_removed", UserID: user.ID})
	w.WriteHeader(http.StatusNoContent)
}

// ---- TOTP ---------------------------------------------------------------------------------

func (s *Server) apiTOTPSetup(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountChange(w, r, true)
	if !ok || !s.confirmedForNewSignIn(w, user) {
		return
	}
	secret := otp.NewSecret()
	if err := s.store.PutChallenge(r.Context(), "totp:"+sess.IDHash, user.ID, "totp_setup", s.box.Seal(secret, "totp-setup:"+user.ID), 10*time.Minute); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	account := user.Email
	if account == "" {
		account = user.Name
	}
	writeJSON(w, http.StatusOK, struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
	}{otp.Encode(secret), otp.URI(secret, s.cfg().Passkeys.RPName, account)})
}

func (s *Server) apiTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountChange(w, r, true)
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
	uid, sealed, err := s.store.TakeChallenge(ctx, "totp:"+sess.IDHash, "totp_setup")
	if err != nil || uid != user.ID {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	secret, err := s.box.Open(sealed, "totp-setup:"+user.ID)
	if err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	step := otp.Match(secret, body.Code, time.Now())
	if step == 0 {
		// Let them try again with the same secret.
		s.store.PutChallenge(ctx, "totp:"+sess.IDHash, user.ID, "totp_setup", sealed, 10*time.Minute)
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_code"})
		return
	}
	if err := s.store.SetTOTP(ctx, user.ID, s.box.Seal(secret, "totp:"+user.ID), step); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "mfa_added", UserID: user.ID, Detail: map[string]any{"method": "totp"}})
	s.notifySignInAdded(r, user, func(m mailText) string { return m.T("mail.sign_in_added.totp") })
	var out apiRecoveryCodes
	if n, _ := s.store.RecoveryCodesLeft(ctx, user.ID); n == 0 {
		codes := s.newRecoveryCodes(r, user.ID)
		out.RecoveryCodes = &codes
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) newRecoveryCodes(r *http.Request, userID string) []string {
	codes := otp.NewRecoveryCodes()
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = store.Hash(otp.NormalizeRecoveryCode(c))
	}
	if err := s.store.ReplaceRecoveryCodes(r.Context(), userID, hashes); err != nil {
		return nil
	}
	s.audit(r, store.AuditEvent{Event: "recovery_codes_created", UserID: userID})
	return codes
}

func (s *Server) apiTOTPRemove(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	ctx := r.Context()
	s.store.DeleteTOTP(ctx, user.ID)
	if !s.hasEnrolledFactor(ctx, user.ID) {
		s.store.DeleteRecoveryCodes(ctx, user.ID)
	}
	s.audit(r, store.AuditEvent{Event: "mfa_removed", UserID: user.ID, Detail: map[string]any{"method": "totp"}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	if !s.hasEnrolledFactor(r.Context(), user.ID) {
		writeJSON(w, http.StatusConflict, apiError{Error: "no_mfa"})
		return
	}
	codes := s.newRecoveryCodes(r, user.ID)
	writeJSON(w, http.StatusOK, apiRecoveryCodes{RecoveryCodes: &codes})
}

// ---- passkeys -----------------------------------------------------------------------------

func (s *Server) apiPasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().PasskeysEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	sess, user, ok := s.accountChange(w, r, true)
	if !ok || !s.confirmedForNewSignIn(w, user) {
		return
	}
	wu, err := s.waUserFor(r.Context(), user)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range wu.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, wsess, err := s.webauthn.BeginRegistration(wu,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	raw, _ := json.Marshal(wsess)
	if err := s.store.PutChallenge(r.Context(), "pkreg:"+sess.IDHash, user.ID, "passkey_register", raw, 5*time.Minute); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) apiPasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if !s.cfg().PasskeysEnabled() {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	sess, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	uid, raw, err := s.store.TakeChallenge(ctx, "pkreg:"+sess.IDHash, "passkey_register")
	if err != nil || uid != user.ID {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	var wsess webauthn.SessionData
	json.Unmarshal(raw, &wsess)
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "passkey_failed"})
		return
	}
	wu, err := s.waUserFor(ctx, user)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	cred, err := s.webauthn.CreateCredential(wu, wsess, parsed)
	if err != nil {
		s.log.Info("passkey registration refused", "err", err)
		writeJSON(w, http.StatusBadRequest, apiError{Error: "passkey_failed"})
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || len(name) > 64 {
		name = "Passkey"
	}
	credJSON, _ := json.Marshal(cred)
	if err := s.store.AddPasskey(ctx, &store.Passkey{ID: passkeyID(cred.ID), UserID: user.ID, Name: name, Credential: credJSON}); err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "passkey_exists"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "passkey_added", UserID: user.ID})
	s.notifySignInAdded(r, user, func(m mailText) string { return m.T("mail.sign_in_added.passkey", "name", name) })
	var out apiRecoveryCodes
	if n, _ := s.store.RecoveryCodesLeft(ctx, user.ID); n == 0 {
		codes := s.newRecoveryCodes(r, user.ID)
		out.RecoveryCodes = &codes
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiPasskeyDelete(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok || !s.removePasskey(w, r, user.ID, r.PathValue("id")) {
		return
	}
	s.audit(r, store.AuditEvent{Event: "passkey_removed", UserID: user.ID})
	w.WriteHeader(http.StatusNoContent)
}

// removePasskey deletes one of the user's passkeys, unless it is their last way to sign in
// (and their recovery codes with it, when no second factor is left). It answers the request
// itself when it refuses, and reports whether the passkey was deleted. The account page and
// the admin API both use it, so the same rules hold for each.
func (s *Server) removePasskey(w http.ResponseWriter, r *http.Request, userID, id string) bool {
	ctx := r.Context()
	keys, err := s.store.Passkeys(ctx, userID)
	if err != nil || !slices.ContainsFunc(keys, func(k *store.Passkey) bool { return k.ID == id }) {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return false
	}
	if !s.keepsASignIn(w, r, userID) {
		return false
	}
	if ok, _ := s.store.DeletePasskey(ctx, userID, id); !ok {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return false
	}
	if !s.hasEnrolledFactor(ctx, userID) {
		s.store.DeleteRecoveryCodes(ctx, userID)
	}
	return true
}

// ---- linked sign-ins ----------------------------------------------------------------------

// apiLinkStart begins adding a provider as a way to sign in. It is an account change like
// any other (POST, session CSRF token, same-origin, recent sign-in), so another site can't
// start it; the provider is asked to let the user pick the account to link.
func (s *Server) apiLinkStart(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok || !s.confirmedForNewSignIn(w, user) {
		return
	}
	up := s.cfg().Upstream(r.PathValue("upstream"))
	if up == nil || !*s.cfg().Account.AllowLink {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	browser := s.browserID(w, r)
	id, ix, err := s.store.CreateInteraction(r.Context(), "link", store.AuthParams{ReturnTo: "account", Prompt: "select_account"}, store.Hash(browser), s.cfg().Tokens.InteractionTTL.D())
	if err != nil || s.store.SetInteractionPending(r.Context(), ix.IDHash, user.ID, "") != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.cfg().URL("/login/" + up.ID + "?" + url.Values{"interaction": {id}}.Encode())})
}

// finishLink attaches the provider identity from an upstream callback to the user who
// started linking (who must still be the one signed in).
func (s *Server) finishLink(w http.ResponseWriter, r *http.Request, ix *store.Interaction, p *store.Profile) {
	s.store.CompleteInteraction(r.Context(), ix.IDHash)
	sess, user := s.currentSession(r)
	if sess == nil || user.ID != ix.PendingUserID {
		s.errorPage(w, r, "expired")
		return
	}
	err := s.store.LinkIdentity(r.Context(), user.ID, p)
	if errors.Is(err, store.ErrConflict) {
		http.Redirect(w, r, s.uiURL("account", url.Values{"notice": {"already_linked"}}), http.StatusSeeOther)
		return
	}
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	s.audit(r, store.AuditEvent{Event: "identity_linked", UserID: user.ID, Detail: map[string]any{"upstream": p.Upstream}})
	s.notifySignInAdded(r, user, func(m mailText) string {
		if p.Email != "" {
			return m.T("mail.sign_in_added.provider_email", "provider", s.upstreamName(p.Upstream), "email", p.Email)
		}
		return m.T("mail.sign_in_added.provider", "provider", s.upstreamName(p.Upstream))
	})
	http.Redirect(w, r, s.uiURL("account", url.Values{"notice": {"linked"}}), http.StatusSeeOther)
}

func (s *Server) apiUnlinkIdentity(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	if _, ok := s.unlinkIdentity(w, r, user.ID, r.PathValue("id")); !ok {
		return
	}
	s.audit(r, store.AuditEvent{Event: "identity_unlinked", UserID: user.ID})
	w.WriteHeader(http.StatusNoContent)
}

// unlinkIdentity removes one of the user's provider sign-ins, unless it is a directory's
// or their last way to sign in. It answers the request itself when it refuses, and returns
// the provider the sign-in was with. The account page and the admin API both use it.
func (s *Server) unlinkIdentity(w http.ResponseWriter, r *http.Request, userID, identityID string) (string, bool) {
	// A sign-in with a provider that is no longer configured counts for nothing, so removing
	// it never needs another method to remain.
	dead, upstream := false, ""
	ids, err := s.store.Identities(r.Context(), userID)
	if err != nil || !slices.ContainsFunc(ids, func(id *store.Identity) bool { return id.ID == identityID }) {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return "", false
	}
	for _, id := range ids {
		if id.ID != identityID {
			continue
		}
		upstream = id.Upstream
		if s.cfg().LDAPProvider(id.Upstream) != nil {
			// The directory's entry is what the account is: it isn't unlinked from it.
			writeJSON(w, http.StatusConflict, apiError{Error: "directory_account"})
			return "", false
		}
		dead = s.cfg().Upstream(id.Upstream) == nil
	}
	if !dead && !s.keepsASignIn(w, r, userID) {
		return "", false
	}
	if ok, _ := s.store.UnlinkIdentity(r.Context(), userID, identityID); !ok {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return "", false
	}
	return upstream, true
}

// ---- deleting the account -----------------------------------------------------------------

func (s *Server) apiDeleteAccount(w http.ResponseWriter, r *http.Request) {
	if !*s.cfg().Account.AllowDelete {
		writeJSON(w, http.StatusForbidden, apiError{Error: "not_allowed"})
		return
	}
	_, user, ok := s.accountChange(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	want := []string{"delete"}
	if user.Email != "" {
		want = append(want, user.Email)
	}
	if !slices.Contains(want, strings.ToLower(strings.TrimSpace(body.Confirm))) {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "confirm"})
		return
	}
	email := user.Email
	defer s.deliveries.poke()
	if err := s.store.DeleteUser(r.Context(), user.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "account_deleted", UserID: user.ID, Detail: map[string]any{"by": "user"}})
	s.clearCookie(w, cookieSession)
	if email != "" {
		m := s.mailText(r, user)
		s.sendMail(r, mailChange, email, letter{text: m, Subject: m.T("mail.account_deleted.subject"), Intro: m.T("mail.account_deleted.intro")})
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.uiURL("logged-out", nil)})
}

// usableSignIns counts the ways a user can sign in with the current configuration (a
// password only while local accounts are on, passkeys only while passkeys are on, providers
// that are still configured, and an emailed code where one signs them in).
func (s *Server) usableSignIns(r *http.Request, userID string) (int, error) {
	ctx := r.Context()
	n := 0
	ids, err := s.store.Identities(ctx, userID)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if s.cfg().Upstream(id.Upstream) != nil || s.cfg().LDAPProvider(id.Upstream) != nil {
			n++
		}
	}
	if s.cfg().LocalEnabled() {
		if _, err := s.store.PasswordHash(ctx, userID); err == nil {
			n++
		}
	}
	if s.cfg().PasskeysEnabled() {
		if pk, err := s.store.Passkeys(ctx, userID); err == nil {
			n += len(pk)
		}
	}
	if u, err := s.store.User(ctx, userID); err == nil && s.signsInByEmail(ctx, u) {
		n++
	}
	return n, nil
}

// signInName is the display name of a provider or directory a sign-in is with (its ID when
// it has none, or is no longer configured).
func (s *Server) signInName(id string) string {
	if up := s.cfg().Upstream(id); up != nil && up.Name != "" {
		return up.Name
	} else if l := s.cfg().LDAPProvider(id); l != nil {
		return l.Name
	}
	return id
}

func (s *Server) upstreamName(id string) string {
	if up := s.cfg().Upstream(id); up != nil && up.Name != "" {
		return up.Name
	}
	return id
}

// notifySignInAdded tells the owner that a new way into their account was added (what
// names it, in the email's language).
func (s *Server) notifySignInAdded(r *http.Request, u *store.User, what func(mailText) string) {
	if u.Email == "" {
		return
	}
	m := s.mailText(r, u)
	s.sendMail(r, mailChange, u.Email, letter{
		text:    m,
		Subject: m.T("mail.sign_in_added.subject"),
		Intro:   m.T("mail.sign_in_added.intro", "what", what(m)),
		Action:  m.T("mail.sign_in_added.action"),
		Link:    s.cfg().URL("/account"),
		Note:    m.T("mail.sign_in_added.note"),
	})
}
