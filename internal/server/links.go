package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/password"
	"github.com/Imposter/gatehouse/internal/store"
)

// Email links (verify, reset, invite, email change) carry their token in the URL fragment
// (#token=...), which browsers never send to servers or put in Referer headers; the page
// posts it to the API.

// Mail classes, each with its own hourly allowance per recipient, so mail someone else
// can cause can't use up what the owner needs:
//   - mailReset: password reset links (each one sent is a working link for the owner);
//   - mailRequested: confirmation and invite links, including a new address's confirmation
//     (which any account holder can send to any address, so it has no say over resets);
//   - mailSecurity: warnings about the account (locks, alerts);
//   - mailChange: notices that something changed (password, email, sign-in methods),
//     which only the account's own actions cause;
//   - mailUnsolicited: notices nobody with the account asked for ("you already have
//     an account").
//
// Mail a request can cause (all but warnings and change notices) also has an hourly budget per
// source network, whatever the recipients, so sub-addressing (victim+1@, victim+2@) or a
// catch-all domain doesn't multiply it.
type mailClass int

const (
	mailReset mailClass = iota
	mailRequested
	mailSecurity
	mailChange
	mailUnsolicited
)

var mailPerHour = map[mailClass]int{mailReset: 10, mailRequested: 10, mailSecurity: 10, mailChange: 10, mailUnsolicited: 2}

const mailPerSourceHour = 20

// mailQuota counts messages per key over a sliding hour (or window, when set).
type mailQuota struct {
	mu     sync.Mutex
	sent   map[string][]time.Time
	window time.Duration
}

func (q *mailQuota) span() time.Duration {
	if q.window == 0 {
		return time.Hour
	}
	return q.window
}

// forget takes back the last message allow recorded for keys.
func (q *mailQuota) forget(keys []string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, k := range keys {
		if v := q.sent[k]; len(v) > 0 {
			q.sent[k] = v[:len(v)-1]
		}
	}
}

// smsQuota limits text messages per hour and per day; a message refused by one limit
// counts against none.
type smsQuota struct {
	hour, day *mailQuota
}

func newSMSQuota() *smsQuota {
	return &smsQuota{hour: &mailQuota{}, day: &mailQuota{window: 24 * time.Hour}}
}

func (q *smsQuota) allow(hour, day quotaWindow) bool {
	if !q.hour.allow(hour.keys, hour.limits) {
		return false
	}
	if !q.day.allow(day.keys, day.limits) {
		q.hour.forget(hour.keys)
		return false
	}
	return true
}

// allow records one message against every key, if each is under its limit: a message
// refused by one limit counts against none, so only mail actually sent is counted.
func (q *mailQuota) allow(keys []string, limits []int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	if q.sent == nil {
		q.sent = map[string][]time.Time{}
	}
	if len(q.sent) > 10000 { // forget idle keys
		for k, v := range q.sent {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > q.span() {
				delete(q.sent, k)
			}
		}
	}
	ok := true
	for i, k := range keys {
		recent := q.sent[k][:0]
		for _, t := range q.sent[k] {
			if now.Sub(t) < q.span() {
				recent = append(recent, t)
			}
		}
		q.sent[k] = recent
		ok = ok && len(recent) < limits[i]
	}
	if ok {
		for _, k := range keys {
			q.sent[k] = append(q.sent[k], now)
		}
	}
	return ok
}

func (s *Server) link(page, token string) string {
	return s.cfg().URL("/ui/" + page + "#token=" + token)
}

// sendMail sends in the background: a slow mail server must not slow sign-up down, or let
// response timing reveal whether an address has an account.
//
// Hourly allowances per recipient and class, and per source network (see mailClass), keep
// Gatehouse from being used to flood an inbox. Extra mail is dropped, logged and audited.
func (s *Server) sendMail(r *http.Request, class mailClass, to string, l letter) {
	if s.mailer == nil || !s.reserveMail(r, class, to, "") {
		return
	}
	s.deliverMail(to, l)
}

// reserveMail counts one message to `to` against its limits, if they allow it, and says
// whether it may be sent. Callers that make a link first ask here, so a link is made (and
// the earlier one replaced) only for mail that will go out. userID, when known, goes into
// the audit record of a dropped message.
func (s *Server) reserveMail(r *http.Request, class mailClass, to, userID string) bool {
	if s.mailer == nil {
		return false
	}
	keys := []string{fmt.Sprintf("%d:%s", class, strings.ToLower(to))}
	limits := []int{mailPerHour[class]}
	if class != mailSecurity && class != mailChange {
		keys = append(keys, "src:"+clientnet.Source(ipFrom(r.Context())))
		limits = append(limits, mailPerSourceHour)
	}
	if s.allowMail(r.Context(), keys, limits) {
		return true
	}
	s.log.Warn("email dropped: hourly limit reached", "class", int(class))
	s.audit(r, store.AuditEvent{Event: "mail_dropped", UserID: userID, Detail: map[string]any{"class": int(class)}})
	return false
}

func (s *Server) sendVerification(r *http.Request, u *store.User, email string) {
	if s.mailer == nil || email == "" || !s.reserveMail(r, mailRequested, email, u.ID) {
		return
	}
	tok, err := s.store.CreateEmailToken(r.Context(), u.ID, "verify", email, s.cfg().Local.LinkTTL.D())
	if err != nil {
		return
	}
	m := s.mailText(r, u)
	s.deliverMail(email, letter{
		text:     m,
		Subject:  m.T("mail.verify.subject"),
		Intro:    m.T("mail.verify.intro"),
		Action:   m.T("mail.verify.action"),
		Link:     s.link("verify", tok),
		Note:     m.T("mail.verify.note", "duration", m.duration(s.cfg().Local.LinkTTL.D())),
		ValidFor: s.cfg().Local.LinkTTL.D(),
	})
}

// publicPOST guards the unauthenticated JSON endpoints (forgot, reset, verify): same-origin
// only, and a custom header, which a cross-site form can't send.
func (s *Server) publicPOST(w http.ResponseWriter, r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.issuerOrigin() {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return false
	}
	if r.Header.Get("X-Gatehouse") != "1" {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return false
	}
	return true
}

func (s *Server) apiForgotPassword(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		Email   string `json:"email"`
		Captcha string `json:"captcha"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if s.mailer == nil || !s.cfg().LocalEnabled() {
		writeJSON(w, http.StatusOK, apiEmailSent{Email: false})
		return
	}
	keys := captchaKeys(r, "")
	if !s.checkCaptcha(w, r, config.CaptchaPasswordForgot, body.Captcha, "", keys) {
		return
	}
	s.captchaFailure(r.Context(), config.CaptchaPasswordForgot, keys) // every request counts
	// The answer is the same whether or not the address has an account.
	// A request the mail limits refuse makes no link, so it can't replace a working one.
	// Accounts whose password isn't Gatehouse's (a directory's, or a provisioning provider's)
	// get no link: the answer is the same, so it doesn't tell them apart.
	if u := s.resetAccount(r.Context(), body.Email); u != nil && !u.Disabled &&
		s.passwordOwner(r.Context(), u.ID) == "" && s.reserveMail(r, mailReset, u.Email, u.ID) {
		ttl := s.cfg().Local.ResetTTL.D()
		tok, err := s.store.CreateEmailToken(r.Context(), u.ID, "reset", u.Email, ttl)
		if err == nil {
			s.audit(r, store.AuditEvent{Event: "password_reset_requested", UserID: u.ID})
			m := s.mailText(r, u)
			s.deliverMail(u.Email, letter{
				text:     m,
				Subject:  m.T("mail.reset.subject"),
				Intro:    m.T("mail.reset.intro"),
				Action:   m.T("mail.reset.action"),
				Link:     s.link("reset", tok),
				Note:     m.T("mail.reset.note", "duration", m.duration(ttl)),
				ValidFor: ttl,
			})
		}
	}
	writeJSON(w, http.StatusOK, apiEmailSent{Email: true})
}

// resetAccount is the account a "forgot password" request for this address is about, or nil:
// the one that signs in with a password there, or the one an emailed code signs in to. The
// latter may have no password (it never had one): the reset gives it its first, which its
// owner could set on the account page just as well. An account that has confirmed the address
// goes before one that hasn't.
func (s *Server) resetAccount(ctx context.Context, email string) *store.User {
	login, err := s.store.PasswordLogin(ctx, email)
	if err == nil && login.User.EmailVerified {
		return login.User
	}
	if u, uerr := s.store.UserByVerifiedEmail(ctx, email); uerr == nil && s.signsInByEmail(ctx, u) {
		return u
	}
	if err != nil {
		return nil
	}
	return login.User
}

// apiEmailSent answers a password reset request: whether an email may have been sent
// (whether or not the address has an account).
type apiEmailSent struct {
	Email bool `json:"email"`
}

// apiLinkInfo is what a link from an email is for. Account and Name, when set, are present
// even if empty.
type apiLinkInfo struct {
	Kind              string          `json:"kind"`
	Email             string          `json:"email"`
	PasswordMinLength int             `json:"password_min_length"`
	PasswordPolicy    password.Policy `json:"password_policy"`
	Confirm           string          `json:"confirm,omitempty"` // session, password or login: what confirming takes
	Account           *string         `json:"account,omitempty"`
	Name              *string         `json:"name,omitempty"`
}

// apiInspectLink says what a link is for, without using it.
func (s *Server) apiInspectLink(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	t, err := s.store.PeekEmailToken(r.Context(), body.Token)
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	out := apiLinkInfo{Kind: t.Kind, Email: t.Email, PasswordMinLength: s.cfg().Local.PasswordMinLength, PasswordPolicy: password.PolicyOf(s.cfg())}
	if t.Kind == "verify" || t.Kind == "email_change" {
		// What confirming takes: the signed-in session of the account that asked, or its
		// password; otherwise the user signs in first.
		out.Confirm = s.confirmMode(r, t.UserID, t.Kind, store.Hash(body.Token))
		if out.Confirm == "session" {
			// Name the account the address goes to, so a session someone else put in this
			// browser can't pass for the reader's own.
			if u, err := s.store.User(r.Context(), t.UserID); err == nil {
				label := s.accountLabel(r.Context(), u)
				out.Account = &label
			}
		}
	}
	if t.Kind == "invite" {
		if u, err := s.store.User(r.Context(), t.UserID); err == nil {
			out.Name = &u.Name
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// apiSetPassword finishes a reset or an invite: a new password, and a verified email (the
// link reached its inbox, or an admin vouched for it).
func (s *Server) apiSetPassword(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
		Name     string `json:"name"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	peek, err := s.store.PeekEmailToken(ctx, body.Token)
	if err != nil || (peek.Kind != "reset" && peek.Kind != "invite") {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	who := password.Owner{Email: peek.Email, Name: strings.TrimSpace(body.Name)}
	if u, err := s.store.User(ctx, peek.UserID); err == nil && who.Name == "" {
		who.Name = u.Name
	}
	if code := s.checkNewPassword(ctx, body.Password, who); code != "" {
		refusePassword(w, code)
		return
	}
	hash, err := password.Hash(ctx, ipFrom(ctx), body.Password) // before the link is spent
	if err != nil {
		writeBusy(w)
		return
	}
	t, err := s.store.UseEmailToken(ctx, body.Token, "reset", "invite")
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	u, err := s.store.User(ctx, t.UserID)
	if err != nil || u.Disabled || u.Email != t.Email {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	if owner := s.passwordOwner(ctx, u.ID); owner != "" {
		writeJSON(w, http.StatusConflict, apiError{Error: owner}) // the directory or the provider owns the password
		return
	}
	if err := s.store.SetPassword(ctx, u.ID, hash); err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
		return
	}
	wasVerified := u.EmailVerified
	s.store.DropRequiredActions(ctx, u.ID, config.ActionUpdatePassword)
	s.store.SetEmailVerified(ctx, u.ID)
	s.store.AttemptSucceeded(ctx, u.ID)
	if name := strings.TrimSpace(body.Name); t.Kind == "invite" && name != "" && len(name) <= 128 {
		s.store.UpdateName(ctx, u.ID, name)
	}
	if t.Kind == "reset" {
		// Every session and every app's grant ends: whoever had the old password is out.
		s.store.RevokeOtherSessions(ctx, u.ID, "")
		s.store.RevokeUserGrants(ctx, u.ID, "password_reset")
		s.deliveries.poke()
		m := s.mailText(r, u)
		intro := m.T("mail.password_reset.intro")
		if !wasVerified {
			// The reset is the first proof that this person owns the address: anything set
			// up before it (passkeys, an authenticator, linked providers) may be someone else's.
			s.store.RemoveOtherSignIns(ctx, u.ID)
			intro = m.T("mail.password_reset.intro_unverified")
		}
		s.sendMail(r, mailChange, u.Email, letter{text: m, Subject: m.T("mail.password_reset.subject"), Intro: intro})
	}
	s.audit(r, store.AuditEvent{Event: "password_set", UserID: u.ID, Detail: map[string]any{"via": t.Kind}})
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.cfg().URL("/account")})
}

func (s *Server) apiVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	peek, err := s.store.PeekEmailToken(ctx, body.Token)
	if err != nil || (peek.Kind != "verify" && peek.Kind != "email_change") {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	// Clicking the link proves the inbox; the account that asked must be the one confirming
	// it (its session, or its password), or anyone could get an address they don't own
	// verified on their account by getting its owner to click once.
	if !s.confirmedBy(w, r, peek.UserID, peek.Kind, store.Hash(body.Token), body.Password) {
		return
	}
	t, err := s.store.UseEmailToken(ctx, body.Token, "verify", "email_change")
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	u, err := s.store.User(ctx, t.UserID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	switch t.Kind {
	case "verify":
		if u.Email != t.Email {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		s.store.SetEmailVerified(ctx, u.ID)
	case "email_change":
		old := u.Email
		if err := s.store.SetEmail(ctx, u.ID, t.Email, true); err != nil {
			writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
			return
		}
		if old != "" {
			m := s.mailText(r, u)
			s.sendMail(r, mailChange, old, letter{
				text:    m,
				Subject: m.T("mail.email_changed.subject"),
				Intro:   m.T("mail.email_changed.intro", "email", t.Email),
			})
		}
	}
	s.store.TakeChallenge(ctx, confirmKey(store.Hash(body.Token)), "confirm_link")
	s.audit(r, store.AuditEvent{Event: "email_verified", UserID: u.ID, Detail: map[string]any{"kind": t.Kind}})
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.cfg().URL("/account")})
}

// confirmMode says how the user who asked for an email link must confirm it here:
// "session" (already signed in as them), "password", or "login" (sign in first). A new
// account's address takes the password when the account has one: such an account is the
// address's own name, so a session put in the reader's browser by someone else would look
// like theirs. An account without a password (a provider sign-in) confirms with its session.
//
// A session present in the browser is enough only for an email change, whose page names the
// account the address goes to. For a verify link it isn't: the session may have been put
// there by someone else, and the page can only show the reader's own address. An account
// without a password signs in from the link instead (apiVerifyByLogin), which the reader
// can only complete as themselves.
//
// After that sign-in (recorded under confirmKey for this link), the session is enough, and
// the page names the account so the reader can see who signed in before confirming.
func (s *Server) confirmMode(r *http.Request, userID, kind, tokenHash string) string {
	_, pwErr := s.store.PasswordHash(r.Context(), userID)
	hasPassword := pwErr == nil && s.cfg().LocalEnabled()
	if sess, u := s.currentSession(r); u != nil && u.ID == userID {
		if kind == "email_change" {
			return "session"
		}
		who, data, err := s.store.PeekChallenge(r.Context(), confirmKey(tokenHash), "confirm_link")
		if err == nil && who == userID && string(data) == sess.IDHash {
			return "session"
		}
	}
	if hasPassword {
		return "password"
	}
	return "login"
}

// apiVerifyByLogin starts a sign-in that confirms a verify link when it completes, for an
// account without a password: whoever signs in must be the account the link is for.
func (s *Server) apiVerifyByLogin(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	peek, err := s.store.PeekEmailToken(r.Context(), body.Token)
	if err != nil || peek.Kind != "verify" || s.confirmMode(r, peek.UserID, peek.Kind, store.Hash(body.Token)) != "login" {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	browser := s.browserID(w, r)
	p := store.AuthParams{ReturnTo: "account", Prompt: "login", ConfirmEmail: store.Hash(body.Token)}
	id, _, err := s.store.CreateInteraction(r.Context(), "account", p, store.Hash(browser), s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.loginURL(id)})
}

// confirmKey names the record of a sign-in started from an email link (by its token hash).
func confirmKey(tokenHash string) string { return "confirm:" + tokenHash }

// confirmedBy checks that the request comes from the account userID: its session, or its
// password (guesses count against the same limits as sign-in).
func (s *Server) confirmedBy(w http.ResponseWriter, r *http.Request, userID, kind, tokenHash, typed string) bool {
	switch s.confirmMode(r, userID, kind, tokenHash) {
	case "session":
		return true
	case "password":
		if typed == "" {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "password_required"})
			return false
		}
		u, err := s.store.User(r.Context(), userID)
		hash, herr := s.store.PasswordHash(r.Context(), userID)
		if err != nil || herr != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_credentials"})
			return false
		}
		release, err := password.Acquire(r.Context(), ipFrom(r.Context())) // before the guess is counted
		if err != nil {
			writeBusy(w)
			return false
		}
		allowed := s.attempt(r, userID, "")
		ok := allowed && password.Matches(hash, typed)
		release()
		if !ok {
			if allowed {
				s.wrongPassword(r, u)
			}
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid_credentials"})
			return false
		}
		s.store.AttemptSucceeded(r.Context(), u.ID)
		return true
	}
	writeJSON(w, http.StatusUnauthorized, apiError{Error: "login_required", LoginURL: s.cfg().URL("/account")})
	return false
}

// ---- for admins (CLI and admin API) -------------------------------------------------------

// Invite creates a password account and returns the link that sets its password. When smtp
// is configured the link is also queued to be emailed (by the running server's mail worker,
// when Invite runs from the CLI), and queued says so.
func (s *Server) Invite(ctx context.Context, email, name string) (*store.User, string, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !validEmail(email) {
		return nil, "", false, errors.New("invalid email address")
	}
	u, err := s.store.CreateLocalUser(ctx, email, name, false)
	if err != nil {
		return nil, "", false, err
	}
	tok, err := s.store.CreateEmailToken(ctx, u.ID, "invite", email, s.cfg().Local.InviteTTL.D())
	if err != nil {
		return nil, "", false, err
	}
	link := s.link("reset", tok)
	s.store.Audit(ctx, &store.AuditEvent{Event: "user_invited", UserID: u.ID})
	if s.mailer != nil {
		m := s.mailText(nil, u) // the realm's default language: nobody has chosen one yet
		err := s.queueMail(ctx, email, letter{
			text:     m,
			Subject:  m.T("mail.invite.subject"),
			Intro:    m.T("mail.invite.intro"),
			Action:   m.T("mail.invite.action"),
			Link:     link,
			Note:     m.T("mail.invite.note", "duration", m.duration(s.cfg().Local.InviteTTL.D())),
			ValidFor: s.cfg().Local.InviteTTL.D(),
		})
		if err != nil {
			s.log.Error("queueing email failed", "err", err)
		}
		return u, link, err == nil, nil
	}
	return u, link, false, nil
}

// ResetLink returns a one-time link that sets a new password for the user (for an admin to
// hand over when there is no email).
func (s *Server) ResetLink(ctx context.Context, userID string) (string, error) {
	u, err := s.store.User(ctx, userID)
	if err != nil {
		return "", err
	}
	if u.Email == "" {
		return "", errors.New("the user has no email address to sign in with")
	}
	switch s.passwordOwner(ctx, u.ID) {
	case "directory_account":
		return "", refused(http.StatusConflict, "directory_account", "the user signs in with a directory (ldap) password, which the directory resets")
	case "provisioned_account":
		return "", refused(http.StatusConflict, "provisioned_account", "SCIM provisioned the user, who signs in through the provider (scim.local_passwords is off)")
	}
	tok, err := s.store.CreateEmailToken(ctx, u.ID, "reset", u.Email, s.cfg().Local.LinkTTL.D())
	if err != nil {
		return "", err
	}
	s.store.Audit(ctx, &store.AuditEvent{Event: "password_reset_link", UserID: u.ID, Detail: map[string]any{"by": "admin"}})
	return s.link("reset", tok), nil
}

// ResetMFA removes a user's second factors and passkeys (they lost their phone, say).
func (s *Server) ResetMFA(ctx context.Context, userID string) error {
	if _, err := s.store.User(ctx, userID); err != nil {
		return err
	}
	if err := s.store.DeleteFactors(ctx, userID); err != nil {
		return err
	}
	return s.store.Audit(ctx, &store.AuditEvent{Event: "mfa_reset", UserID: userID, Detail: map[string]any{"by": "admin"}})
}

// accountLabel describes an account for a confirmation page by what its providers vouch
// for (each provider's name and the address it verified), not by anything the account's
// owner chose, so the reader can tell whether it is theirs. An account without providers
// is described by its address.
func (s *Server) accountLabel(ctx context.Context, u *store.User) string {
	ids, _ := s.store.Identities(ctx, u.ID)
	if len(ids) == 0 {
		return u.Email
	}
	var parts []string
	for _, id := range ids {
		name := id.Upstream
		for _, up := range s.cfg().Upstreams {
			if up.ID == id.Upstream && up.Name != "" {
				name = up.Name
			}
		}
		who := id.Email
		if who == "" {
			who = "an account with no verified address"
		}
		parts = append(parts, name+" as "+who)
	}
	return strings.Join(parts, "; ")
}
