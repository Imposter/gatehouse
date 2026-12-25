package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// Required actions: what a user is asked to do after signing in and before returning to the
// app. Admins set some on a user (verify their email, change their password, set up an
// authenticator app or a second factor, review their profile); others follow from the
// realm's policy (mfa.required_for, terms, attributes required at sign-up) and are worked
// out at each sign-in. Each is dropped once it's done.
//
// They are enforced where a sign-in returns to an app (authorization requests and device
// approvals). The account page itself and CIBA approvals don't ask for them: they aren't a
// return to an app, and the account page is where most actions are done.

// pendingActions works out what u has left to do, in the order it is asked for, and drops
// stored actions that are done.
func (s *Server) pendingActions(ctx context.Context, u *store.User) []string {
	var pending, done []string
	need := func(a string, ok bool) {
		if ok {
			pending = append(pending, a)
		}
	}
	stored := func(a string) bool { return slices.Contains(u.RequiredActions, a) }
	for _, a := range u.RequiredActions {
		switch {
		case a == config.ActionVerifyEmail && (u.EmailVerified || u.Email == ""),
			a == config.ActionConfigureTOTP && s.hasTOTP(ctx, u.ID),
			a == config.ActionConfigureMFA && s.hasEnrolledFactor(ctx, u.ID),
			!slices.Contains(config.RequiredActions, a):
			done = append(done, a)
		}
	}
	if len(done) > 0 {
		s.store.DropRequiredActions(ctx, u.ID, done...)
	}
	left := func(a string) bool { return stored(a) && !slices.Contains(done, a) }
	need(config.ActionVerifyEmail, left(config.ActionVerifyEmail) && s.mailer != nil)
	need(config.ActionUpdatePassword, left(config.ActionUpdatePassword) && s.cfg().LocalEnabled() && s.passwordOwner(ctx, u.ID) == "")
	need(config.ActionConfigureTOTP, left(config.ActionConfigureTOTP) && s.cfg().LocalEnabled())
	need(config.ActionConfigureMFA, (left(config.ActionConfigureMFA) || s.mfaRequired(ctx, u)) && s.canEnrollFactor(ctx, u) && !s.hasEnrolledFactor(ctx, u.ID))
	need(config.ActionUpdateProfile, left(config.ActionUpdateProfile) || s.missingAttributes(ctx, u))
	need(config.ActionAcceptTerms, s.cfg().TermsRequired() && u.TermsVersion != s.cfg().Terms.Version)
	return pending
}

func (s *Server) hasTOTP(ctx context.Context, userID string) bool {
	_, err := s.store.TOTPSecret(ctx, userID)
	return err == nil
}

// mfaRequired reports whether mfa.required_for names u.
func (s *Server) mfaRequired(ctx context.Context, u *store.User) bool {
	rule := s.cfg().MFA.RequiredFor
	return rule != nil && rule.Allows(&s.principalOf(ctx, u).sub)
}

// canEnrollFactor reports whether u could set up a second factor here: an authenticator app
// (it goes with a password or an emailed code), a passkey, or a phone number. Accounts that sign in only with a
// provider rely on the provider's own second factor, so policy doesn't stop them.
func (s *Server) canEnrollFactor(ctx context.Context, u *store.User) bool {
	if s.cfg().PasskeysEnabled() || s.cfg().SMSSecondFactor() {
		return true
	}
	if s.directoryBacked(ctx, u.ID) {
		return true // an authenticator app, with the directory's password
	}
	return s.signsInHere(ctx, u)
}

// signsInHere reports whether u can sign in with a password or an emailed code: the sign-ins
// an authenticator app is the second step of.
func (s *Server) signsInHere(ctx context.Context, u *store.User) bool {
	if _, err := s.store.PasswordHash(ctx, u.ID); err == nil && s.cfg().LocalEnabled() {
		return true
	}
	return s.signsInByEmail(ctx, u)
}

// missingAttributes reports whether u lacks an attribute required at sign-up (one added to
// the configuration after they signed up, say).
func (s *Server) missingAttributes(ctx context.Context, u *store.User) bool {
	var required []string
	for _, a := range s.cfg().Attributes {
		if a.RequiredAtSignup {
			required = append(required, a.Name)
		}
	}
	if len(required) == 0 {
		return false
	}
	have, err := s.store.UserAttributes(ctx, u.ID)
	if err != nil {
		return false
	}
	for _, name := range required {
		if !slices.ContainsFunc(have, func(x *store.UserAttribute) bool { return x.Name == name }) {
			return true
		}
	}
	return false
}

// interactionActions are the user's pending actions for this sign-in: theirs, and a second
// factor to set up when the request needs an acr level only one can reach.
func (s *Server) interactionActions(ctx context.Context, ix *store.Interaction, u *store.User, sess *store.Session) []string {
	actions := s.pendingActions(ctx, u)
	if !slices.Contains(actions, config.ActionConfigureMFA) && sess != nil && s.acrEnrolment(ctx, ix, u, sess.AMR) {
		actions = append(actions, config.ActionConfigureMFA)
		slices.SortStableFunc(actions, func(a, b string) int {
			return slices.Index(config.RequiredActions, a) - slices.Index(config.RequiredActions, b)
		})
	}
	return actions
}

// needsRecentSignIn: the actions whose account changes need a recent sign-in.
func needsRecentSignIn(actions []string) bool {
	return slices.Contains(actions, config.ActionConfigureTOTP) || slices.Contains(actions, config.ActionConfigureMFA)
}

// proceedActions sends the user to the required actions page if they have any left, and
// reports whether the sign-in may go on.
func (s *Server) proceedActions(w http.ResponseWriter, r *http.Request, interactionID string, ix *store.Interaction, u *store.User, sess *store.Session) bool {
	ctx := r.Context()
	actions := s.interactionActions(ctx, ix, u, sess)
	if len(actions) == 0 {
		return true
	}
	p := &ix.Params
	if ix.Kind == "authorize" && hasPrompt(p, "none") {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.authError(w, r, p, "interaction_required", "the user has required actions")
		return false
	}
	if needsRecentSignIn(actions) && !s.recentAuth(sess) {
		// Setting up a factor needs a recent sign-in: sign in again first.
		nid, _, err := s.store.CreateInteraction(ctx, ix.Kind, *p, ix.BrowserHash, s.cfg().Tokens.InteractionTTL.D())
		if err != nil {
			s.errorPage(w, r, "server_error")
			return false
		}
		s.store.CompleteInteraction(ctx, ix.IDHash)
		http.Redirect(w, r, s.loginURL(nid), http.StatusSeeOther)
		return false
	}
	http.Redirect(w, r, s.uiURL("actions", url.Values{"i": {interactionID}}), http.StatusSeeOther)
	return false
}

// apiActions is the required actions page's view of the interaction.
type apiActions struct {
	Actions []string  `json:"actions"`
	CSRF    string    `json:"csrf"`
	Terms   *apiTerms `json:"terms,omitempty"`
}

type apiTerms struct {
	Version string `json:"version"`
	URL     string `json:"url"`
}

// actionsInteraction loads a signed-in interaction for the actions page: in its browser,
// with its session.
func (s *Server) actionsInteraction(w http.ResponseWriter, r *http.Request, post bool) (*store.Interaction, *store.User, bool) {
	ix, ok := s.interaction(w, r)
	if !ok {
		return nil, nil, false
	}
	if post && !s.checkCSRF(r, ix.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return nil, nil, false
	}
	sess, u := s.currentSession(r)
	if ix.UserID == "" || (ix.Kind != "authorize" && ix.Kind != "device" && ix.Kind != "saml") || sess == nil || sess.IDHash != ix.SessionHash || u.ID != ix.UserID {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return nil, nil, false
	}
	return ix, u, true
}

func (s *Server) apiGetActions(w http.ResponseWriter, r *http.Request) {
	ix, u, ok := s.actionsInteraction(w, r, false)
	if !ok {
		return
	}
	sess, _ := s.currentSession(r)
	out := apiActions{Actions: s.interactionActions(r.Context(), ix, u, sess), CSRF: ix.CSRF}
	if out.Actions == nil {
		out.Actions = []string{}
	}
	if s.cfg().TermsRequired() {
		out.Terms = &apiTerms{Version: s.cfg().Terms.Version, URL: s.cfg().Terms.URL}
	}
	writeJSON(w, http.StatusOK, out)
}

// apiAcceptTerms records the user's acceptance of the current terms.
func (s *Server) apiAcceptTerms(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.actionsInteraction(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Version string `json:"version"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if !s.cfg().TermsRequired() || body.Version != s.cfg().Terms.Version {
		writeJSON(w, http.StatusConflict, apiError{Error: "terms_changed"})
		return
	}
	if err := s.store.AcceptTerms(r.Context(), u.ID, body.Version, time.Now().Unix()); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.audit(r, store.AuditEvent{Event: "terms_accepted", UserID: u.ID, Detail: map[string]any{"version": body.Version}})
	w.WriteHeader(http.StatusNoContent)
}

// apiActionsContinue goes back to the sign-in once every action is done.
func (s *Server) apiActionsContinue(w http.ResponseWriter, r *http.Request) {
	ix, u, ok := s.actionsInteraction(w, r, true)
	if !ok {
		return
	}
	sess, _ := s.currentSession(r)
	if left := s.interactionActions(r.Context(), ix, u, sess); len(left) > 0 {
		writeJSON(w, http.StatusConflict, apiActionsPending{Error: "actions_pending", Actions: left})
		return
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.cfg().URL("/resume?" + url.Values{"interaction": {r.PathValue("id")}}.Encode())})
}

type apiActionsPending struct {
	Error   string   `json:"error"`
	Actions []string `json:"actions"`
}

// SetRequiredActions sets the actions an admin asks of a user at their next sign-in (any
// of config.RequiredActions; accept_terms asks for the current terms again). by is who
// asked, for the audit log.
func (s *Server) SetRequiredActions(ctx context.Context, userID string, actions []string, by string) error {
	u, err := s.store.User(ctx, userID)
	if err != nil {
		return err
	}
	var list []string
	for _, a := range actions {
		if !slices.Contains(config.RequiredActions, a) {
			return refused(http.StatusBadRequest, "invalid_action", "unknown required action "+a+"; one of verify_email, update_password, configure_totp, configure_mfa, update_profile, accept_terms")
		}
		switch {
		case a == config.ActionAcceptTerms:
			if !s.cfg().TermsRequired() {
				return refused(http.StatusBadRequest, "invalid_action", "accept_terms needs terms with required: true")
			}
			if err := s.store.AcceptTerms(ctx, u.ID, "", 0); err != nil {
				return err
			}
			continue // asked for by the version, not stored
		case a == config.ActionVerifyEmail && s.mailer == nil:
			return refused(http.StatusBadRequest, "invalid_action", "verify_email needs email (smtp, sendgrid or twilio_email)")
		}
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	if err := s.store.SetRequiredActions(ctx, u.ID, list); err != nil {
		return err
	}
	return s.store.Audit(ctx, &store.AuditEvent{Event: "required_actions_set", UserID: u.ID, Detail: map[string]any{"actions": actions, "by": by}})
}

// adminSetRequiredActions: PUT /admin/api/v1/users/{id}/required-actions {"actions": [...]}.
func (s *Server) adminSetRequiredActions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Actions []string `json:"actions"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if err := s.SetRequiredActions(r.Context(), r.PathValue("id"), body.Actions, "admin"); err != nil {
		writeDirectoryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
