package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/store"
)

// Email links (verify, reset, invite, email change) carry their token in the URL fragment
// (#token=...), which browsers never send to servers or put in Referer headers; the page
// posts it to the API.

func (s *Server) link(page, token string) string { return s.cfg.URL("/ui/" + page + "#token=" + token) }

// sendMail sends in the background: a slow mail server must not slow sign-up down, or let
// response timing reveal whether an address has an account.
func (s *Server) sendMail(r *http.Request, to, subject, body string) {
	if s.mailer == nil {
		return
	}
	name := s.cfg.Passkeys.RPName
	body += "\n\n-- \n" + name + " · " + s.cfg.Issuer + "\n"
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := s.mailer.Send(ctx, to, subject+" – "+name, body); err != nil {
			s.log.Error("sending email failed", "err", err)
		}
	}()
}

func (s *Server) sendVerification(r *http.Request, u *store.User, email string) {
	if s.mailer == nil || email == "" {
		return
	}
	tok, err := s.store.CreateEmailToken(r.Context(), u.ID, "verify", email, s.cfg.Local.LinkTTL.D())
	if err != nil {
		return
	}
	s.sendMail(r, email, "Confirm your email address",
		"Confirm this address to finish setting up your account:\n\n"+s.link("verify", tok)+
			"\n\nThe link works once and expires in "+human(s.cfg.Local.LinkTTL.D())+". If you didn't sign up, ignore this email.")
}

func human(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	case d >= time.Hour:
		return "an hour"
	}
	return d.String()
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
		Email string `json:"email"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if s.mailer == nil || !s.cfg.LocalEnabled() {
		writeJSON(w, http.StatusOK, map[string]any{"email": false})
		return
	}
	// The answer is the same whether or not the address has an account.
	if login, err := s.store.PasswordLogin(r.Context(), body.Email); err == nil && !login.User.Disabled {
		tok, err := s.store.CreateEmailToken(r.Context(), login.User.ID, "reset", login.User.Email, time.Duration(s.cfg.Local.LinkTTL))
		if err == nil {
			s.audit(r, store.AuditEvent{Event: "password_reset_requested", UserID: login.User.ID})
			s.sendMail(r, login.User.Email, "Reset your password",
				"Choose a new password here:\n\n"+s.link("reset", tok)+
					"\n\nThe link works once and expires in an hour. If you didn't ask for this, ignore this email; your password hasn't changed.")
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"email": true})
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
	out := map[string]any{"kind": t.Kind, "email": t.Email, "password_min_length": s.cfg.Local.PasswordMinLength}
	if t.Kind == "invite" {
		if u, err := s.store.User(r.Context(), t.UserID); err == nil {
			out["name"] = u.Name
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
	if err := s.checkPasswordPolicy(body.Password, peek.Email); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "weak_password"})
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
	if err := s.store.SetPassword(ctx, u.ID, hashPassword(body.Password)); err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "email_taken"})
		return
	}
	s.store.SetEmailVerified(ctx, u.ID)
	if name := strings.TrimSpace(body.Name); t.Kind == "invite" && name != "" && len(name) <= 128 {
		s.store.UpdateName(ctx, u.ID, name)
	}
	if t.Kind == "reset" {
		s.store.RevokeOtherSessions(ctx, u.ID, "") // every session, everywhere
		s.sendMail(r, u.Email, "Your password was changed",
			"The password for your account was just reset. If this wasn't you, contact your administrator.")
	}
	s.audit(r, store.AuditEvent{Event: "password_set", UserID: u.ID, Detail: map[string]any{"via": t.Kind}})
	writeJSON(w, http.StatusOK, map[string]string{"redirect": s.cfg.URL("/account")})
}

func (s *Server) apiVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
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
			s.sendMail(r, old, "Your email address was changed",
				"Your account's email address was changed to "+t.Email+". If this wasn't you, contact your administrator.")
		}
	}
	s.audit(r, store.AuditEvent{Event: "email_verified", UserID: u.ID, Detail: map[string]any{"kind": t.Kind}})
	writeJSON(w, http.StatusOK, map[string]string{"redirect": s.cfg.URL("/account")})
}

// ---- for admins (CLI and admin API) -------------------------------------------------------

// Invite creates a password account and returns the link that sets its password. The link
// is also emailed when smtp is configured.
func (s *Server) Invite(ctx context.Context, email, name string) (*store.User, string, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !validEmail(email) {
		return nil, "", false, errors.New("invalid email address")
	}
	u, err := s.store.CreateLocalUser(ctx, email, name, false)
	if err != nil {
		return nil, "", false, err
	}
	tok, err := s.store.CreateEmailToken(ctx, u.ID, "invite", email, s.cfg.Local.InviteTTL.D())
	if err != nil {
		return nil, "", false, err
	}
	link := s.link("reset", tok)
	s.store.Audit(ctx, &store.AuditEvent{Event: "user_invited", UserID: u.ID})
	if s.mailer != nil {
		err := s.mailer.Send(ctx, email, "You're invited – "+s.cfg.Passkeys.RPName,
			"An account has been created for you. Choose a password to start using it:\n\n"+link+
				"\n\nThe link works once and expires in "+human(s.cfg.Local.InviteTTL.D())+".")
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
	tok, err := s.store.CreateEmailToken(ctx, u.ID, "reset", u.Email, s.cfg.Local.LinkTTL.D())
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
