package server

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/password"
	"github.com/Imposter/gatehouse/internal/store"
)

// The JSON API behind the UI. It is same-origin only: state-changing calls need the
// X-CSRF-Token header (a value the UI got from a GET), which a cross-site page can neither
// read nor send without a CORS preflight that this API never allows.

type apiError struct {
	Error    string `json:"error"`
	LoginURL string `json:"login_url,omitempty"`
}

// apiRedirect tells the UI where to go next.
type apiRedirect struct {
	Redirect string `json:"redirect"`
}

// apiLoginStep is a sign-in that needs another step before it can redirect: confirming the
// email address (check_email), or a second factor (mfa, with the methods available).
type apiLoginStep struct {
	Stage   string   `json:"stage"`
	Reason  string   `json:"reason,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

func (s *Server) checkCSRF(r *http.Request, expected string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		iu, _ := url.Parse(s.cfg().Issuer)
		if origin != iu.Scheme+"://"+iu.Host {
			return false
		}
	}
	got := r.Header.Get("X-CSRF-Token")
	return expected != "" && got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if r.ContentLength == 0 {
		return true
	}
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_request"})
		return false
	}
	return true
}

type apiProvider struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	LoginURL string `json:"login_url"`
}

type apiClient struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Host       string `json:"host,omitempty"`
	Kind       string `json:"kind"`
	FirstParty bool   `json:"first_party"`
}

type apiResource struct {
	URL  string `json:"url"`
	Name string `json:"name"`
}

type apiUser struct {
	ID       string `json:"id"`
	Email    string `json:"email,omitempty"`
	Name     string `json:"name,omitempty"`
	Picture  string `json:"picture,omitempty"`
	Upstream string `json:"upstream"`
}

func toAPIUser(u *store.User) apiUser {
	return apiUser{ID: u.ID, Email: u.Email, Name: u.Name, Picture: u.Picture, Upstream: u.Upstream}
}

// interaction loads a pending interaction for the browser that owns it.
func (s *Server) interaction(w http.ResponseWriter, r *http.Request) (*store.Interaction, bool) {
	ix, err := s.store.PendingInteraction(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return nil, false
	}
	if ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "wrong_browser"})
		return nil, false
	}
	return ix, true
}

func (s *Server) providers(interactionID string) []apiProvider {
	out := make([]apiProvider, 0, len(s.cfg().Upstreams))
	for _, up := range s.cfg().Upstreams {
		out = append(out, apiProvider{ID: up.ID, Name: up.Name, LoginURL: s.cfg().URL("/login/" + up.ID + "?" + url.Values{"interaction": {interactionID}}.Encode())})
	}
	return out
}

// apiInteraction tells the UI what to show: provider choice, consent, or logout.
func (s *Server) apiInteraction(w http.ResponseWriter, r *http.Request) {
	ix, ok := s.interaction(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var out apiInteractionState
	var cl *client
	if ix.Params.ClientID != "" {
		cl, _ = s.interactionClient(r.Context(), ix.Params.ClientID)
		if cl == nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		out.Client = &apiClient{ID: cl.ID, Name: cl.DisplayName(), Host: cl.Host, Kind: string(cl.Kind), FirstParty: cl.FirstParty}
	}
	res := s.cfg().Resource(ix.Params.Resource)
	out.Theme = s.themeFor(cl, res)
	out.CSRF = ix.CSRF
	var resource *apiResource
	if res != nil {
		resource = &apiResource{URL: res.URL, Name: res.DisplayName()}
	}
	switch {
	case ix.Kind == "logout":
		out.Stage = "logout"
	case ix.UserID == "" && ix.PendingUserID != "":
		out.Stage = "mfa"
		out.mfaStage = &mfaStage{}
		if u, err := s.store.User(r.Context(), ix.PendingUserID); err == nil {
			out.mfaStage.Methods = s.offeredFactors(r.Context(), ix, u)
			if ix.Params.StepUp != nil {
				out.mfaStage.StepUp = true
			}
		}
	case ix.UserID == "":
		out.Stage = "login"
		out.loginStage = &loginStage{
			Providers: s.providers(id),
			Reauth:    hasPrompt(&ix.Params, "login") && ix.Kind == "account",
			Local: apiLocal{
				Enabled:           s.cfg().LocalEnabled() || s.cfg().DirectoryPasswords(),
				Directory:         s.cfg().DirectoryPasswords(),
				Signup:            s.cfg().LocalEnabled() && s.cfg().Local.Signup != config.SignupInvite,
				SignupDomains:     s.signupDomains(),
				Forgot:            s.cfg().LocalEnabled() && s.mailer != nil,
				PasswordMinLength: s.cfg().Local.PasswordMinLength,
				PasswordPolicy:    password.PolicyOf(s.cfg()),
				EmailCode:         s.cfg().EmailSignIn() && s.mailer != nil,
				MagicLink:         s.cfg().EmailSignIn() && s.mailer != nil && s.cfg().Local.MagicLink.Enabled,
				EmailSignup:       s.offersEmailSignup(ix),
			},
			Passkeys:         s.cfg().PasskeysEnabled(),
			Captcha:          s.captchaFor(r, ix),
			SignupAttributes: s.editableAttributes(nil),
		}
	case ix.Kind == "device":
		u, err := s.store.User(r.Context(), ix.UserID)
		if err != nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		if _, err := s.store.PendingDevice(r.Context(), ix.Params.DeviceCode); err != nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		out.Stage = "device"
		out.approvalStage = &approvalStage{User: toAPIUser(u), Scopes: ix.Params.Scopes, Resource: resource}
	case ix.Kind == "authorize" && ix.Params.PickOrg:
		u, err := s.store.User(r.Context(), ix.UserID)
		if err != nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		orgs, err := s.store.UserOrgs(r.Context(), u.ID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		out.Stage = "organization"
		out.approvalStage = &approvalStage{User: toAPIUser(u), Scopes: ix.Params.Scopes}
		out.orgStage = &orgStage{Organizations: []apiOrg{}}
		for _, o := range orgs {
			out.orgStage.Organizations = append(out.orgStage.Organizations, toAPIOrg(o.Org))
		}
	case ix.Kind == "authorize":
		u, err := s.store.User(r.Context(), ix.UserID)
		if err != nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		redirect, _ := url.Parse(ix.Params.RedirectURI)
		out.Stage = "consent"
		out.approvalStage = &approvalStage{User: toAPIUser(u), Scopes: ix.Params.Scopes, Resource: resource}
		if ix.Params.OrgID != "" {
			if o, err := s.store.Org(r.Context(), ix.Params.OrgID); err == nil {
				ao := toAPIOrg(o)
				out.approvalStage.Organization = &ao
			}
		}
		out.consentStage = &consentStage{RedirectHost: redirect.Hostname(), Loopback: isLoopbackRedirect(ix.Params.RedirectURI)}
	default:
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// apiInteractionState is what the UI shows for an interaction. The members of each stage
// are in the embedded struct for it, present only at that stage.
type apiInteractionState struct {
	Stage  string     `json:"stage"` // login, mfa, consent, device, organization or logout
	Theme  string     `json:"theme"`
	Client *apiClient `json:"client,omitempty"`
	CSRF   string     `json:"csrf"`
	*loginStage
	*mfaStage
	*approvalStage // consent and device
	*consentStage
	*orgStage
}

type loginStage struct {
	Providers []apiProvider `json:"providers"`
	Reauth    bool          `json:"reauth"`
	Local     apiLocal      `json:"local"`
	Passkeys  bool          `json:"passkeys"`
	Captcha   *apiCaptcha   `json:"captcha,omitempty"`
	// SignupAttributes are the attributes the sign-up form asks for.
	SignupAttributes []apiAttribute `json:"signup_attributes"`
}

// apiLocal describes local (password) accounts at the login page.
type apiLocal struct {
	Enabled bool `json:"enabled"`
	// Directory: the password form also signs in to a directory (ldap), with a username.
	Directory         bool     `json:"directory,omitempty"`
	Signup            bool     `json:"signup"`
	SignupDomains     []string `json:"signup_domains"`
	Forgot            bool     `json:"forgot"`
	PasswordMinLength int      `json:"password_min_length"`
	// PasswordPolicy is what a new password must meet, for the hints at sign-up.
	PasswordPolicy password.Policy `json:"password_policy"`
	// EmailCode offers sign-in with a code sent by email; MagicLink says the email has a
	// sign-in link too.
	EmailCode bool `json:"email_code"`
	MagicLink bool `json:"magic_link"`
	// EmailSignup: someone new can sign up with that code, without a password.
	EmailSignup bool `json:"email_signup"`
}

type mfaStage struct {
	Methods []string `json:"methods"`
	// StepUp: the user is signed in, and the app asks for a stronger sign-in.
	StepUp bool `json:"step_up,omitempty"`
}

type approvalStage struct {
	User     apiUser      `json:"user"`
	Scopes   []string     `json:"scopes"`
	Resource *apiResource `json:"resource,omitempty"`
	// Organization is the organization the sign-in is for.
	Organization *apiOrg `json:"organization,omitempty"`
}

type consentStage struct {
	RedirectHost string `json:"redirect_host"`
	Loopback     bool   `json:"loopback"`
}

func (s *Server) apiConsent(w http.ResponseWriter, r *http.Request) {
	ix, ok := s.interaction(w, r)
	if !ok {
		return
	}
	// An impersonation approves nothing for the user (consent, a device).
	if sess, _ := s.currentSession(r); s.impersonating(w, sess) {
		return
	}
	if !s.checkCSRF(r, ix.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Remember bool   `json:"remember"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	if ix.Kind != "authorize" || ix.UserID == "" || ix.Params.PickOrg {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	cl, err := s.resolveClient(r.Context(), ix.Params.ClientID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	u, err1 := s.store.User(r.Context(), ix.UserID)
	sess, err2 := s.store.SessionByHash(r.Context(), ix.SessionHash)
	if err1 != nil || err2 != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	p := &ix.Params
	if body.Decision != "allow" {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "consent_denied", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource})
		writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.clientRedirectURL(p, authErrorParams("access_denied", ""))})
		return
	}
	if !s.mayUse(cl, s.cfg().Resource(p.Resource), u) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	if body.Remember && !isLoopbackRedirect(p.RedirectURI) {
		s.store.SaveConsent(r.Context(), u.ID, cl.ID, p.Resource, p.Scopes)
	}
	target, err := s.codeRedirect(r, ix, cl, u, sess)
	if err != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: target})
}

// ---- logout ------------------------------------------------------------------------------

// handleEndSession is OpenID Connect RP-initiated logout. With a valid id_token_hint for
// the current session it signs out at once; otherwise the user confirms in the UI.
func (s *Server) handleEndSession(w http.ResponseWriter, r *http.Request) {
	form, err := parseForm(w, r)
	if err != nil {
		s.errorPage(w, r, "invalid_request")
		return
	}
	hint, requestedLogout, state, clientID := form.Get("id_token_hint"), form.Get("post_logout_redirect_uri"), form.Get("state"), form.Get("client_id")
	var hinted *idClaims
	if hint != "" {
		var c idClaims
		if err := s.keys.Verify(hint, keys.TypID, &c); err == nil && c.Issuer == s.cfg().Issuer {
			hinted = &c
			if clientID == "" {
				clientID = c.Audience
			} else if clientID != c.Audience {
				s.errorPage(w, r, "invalid_request")
				return
			}
		}
	}
	// Where to go after logout: a registered URI that the request names exactly, as the
	// registration spells it; never the request's own text.
	postLogout := ""
	if requestedLogout != "" {
		cl, err := s.resolveClient(r.Context(), clientID)
		i := -1
		if err == nil {
			i = slices.Index(cl.PostLogoutRedirectURIs, requestedLogout)
		}
		if i < 0 {
			s.errorPage(w, r, "invalid_redirect_uri")
			return
		}
		postLogout = cl.PostLogoutRedirectURIs[i]
	}
	sess, user := s.currentSession(r)
	if hinted != nil && (sess == nil || (hinted.SessionID != "" && store.SID(sess.IDHash) == hinted.SessionID)) {
		if sess != nil {
			s.store.RevokeSession(r.Context(), sess.IDHash, "")
			s.deliveries.poke()
			s.audit(r, store.AuditEvent{Event: "logout", ClientID: clientID, UserID: user.ID})
		}
		s.clearCookie(w, cookieSession)
		http.Redirect(w, r, s.afterLogout(postLogout, state), http.StatusSeeOther)
		return
	}
	if sess == nil {
		http.Redirect(w, r, s.afterLogout(postLogout, state), http.StatusSeeOther)
		return
	}
	browser := s.browserID(w, r)
	id, _, err := s.store.CreateInteraction(r.Context(), "logout", store.AuthParams{ClientID: clientID, RedirectURI: postLogout, State: state, UILocales: cleanUILocales(form.Get("ui_locales"))}, store.Hash(browser), s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	http.Redirect(w, r, s.uiURL("logout", url.Values{"i": {id}}), http.StatusSeeOther)
}

func (s *Server) afterLogout(postLogout, state string) string {
	if postLogout == "" {
		return s.uiURL("logged-out", nil)
	}
	u, _ := url.Parse(postLogout)
	if state != "" {
		q := u.Query()
		q.Set("state", state)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (s *Server) apiLogoutConfirm(w http.ResponseWriter, r *http.Request) {
	ix, ok := s.interaction(w, r)
	if !ok {
		return
	}
	if ix.Kind != "logout" || !s.checkCSRF(r, ix.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	s.store.CompleteInteraction(r.Context(), ix.IDHash)
	if sess, user := s.currentSession(r); sess != nil {
		s.store.RevokeSession(r.Context(), sess.IDHash, "")
		s.deliveries.poke()
		s.audit(r, store.AuditEvent{Event: "logout", ClientID: ix.Params.ClientID, UserID: user.ID})
	}
	s.clearCookie(w, cookieSession)
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.afterLogout(ix.Params.RedirectURI, ix.Params.State)})
}

// ---- account -----------------------------------------------------------------------------

type apiSession struct {
	ID         string `json:"id"`
	Current    bool   `json:"current"`
	Upstream   string `json:"upstream"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at"`
	UserAgent  string `json:"user_agent"`
	IP         string `json:"ip"`
}

type apiApp struct {
	GrantID    string       `json:"grant_id"`
	Client     apiClient    `json:"client"`
	Resource   *apiResource `json:"resource,omitempty"`
	Scopes     []string     `json:"scopes"`
	CreatedAt  int64        `json:"created_at"`
	LastUsedAt int64        `json:"last_used_at"`
}

func (s *Server) accountSession(w http.ResponseWriter, r *http.Request) (*store.Session, *store.User, bool) {
	sess, user := s.currentSession(r)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "login_required", LoginURL: s.cfg().URL("/account")})
		return nil, nil, false
	}
	return sess, user, true
}

func (s *Server) apiAccount(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	sessions, _ := s.store.UserSessions(r.Context(), user.ID)
	outSessions := []apiSession{}
	for _, x := range sessions {
		outSessions = append(outSessions, apiSession{ID: x.IDHash, Current: x.IDHash == sess.IDHash, Upstream: x.Upstream, CreatedAt: x.CreatedAt, LastSeenAt: x.LastSeenAt, UserAgent: x.UserAgent, IP: x.IP})
	}
	grants, _ := s.store.Grants(r.Context(), store.GrantFilter{UserID: user.ID})
	apps := []apiApp{}
	for _, g := range grants {
		app := apiApp{GrantID: g.ID, Client: apiClient{ID: g.ClientID, Name: g.ClientID}, Scopes: g.Scopes, CreatedAt: g.CreatedAt, LastUsedAt: g.LastUsedAt}
		if cl, err := s.resolveClient(r.Context(), g.ClientID); err == nil {
			app.Client = apiClient{ID: cl.ID, Name: cl.DisplayName(), Host: cl.Host, Kind: string(cl.Kind), FirstParty: cl.FirstParty}
		}
		if res := s.cfg().Resource(g.Resource); res != nil {
			app.Resource = &apiResource{URL: res.URL, Name: res.DisplayName()}
		}
		apps = append(apps, app)
	}
	writeJSON(w, http.StatusOK, apiAccountPage{
		User:     toAPIUser(user),
		Roles:    s.rolesFor(r.Context(), user),
		Sessions: outSessions,
		Apps:     apps,
		CSRF:     sess.CSRF,
		Theme:    s.cfg().UI.Theme,
		Profile:  apiProfile{Name: user.Name, Email: user.Email, EmailVerified: user.EmailVerified, Locale: user.Locale, Locales: s.offeredLocales()},
		Security: s.accountSecurity(r, sess, user),
		Attributes: func() []apiAttribute {
			values, err := s.UserAttributes(r.Context(), user.ID)
			if err != nil {
				values = Attributes{}
			}
			return s.editableAttributes(values)
		}(),
		Organizations: s.cfg().Organizations.Enabled,
		Impersonation: s.impersonationOf(r, sess),
	})
}

// apiAccountPage is everything the account page shows.
type apiAccountPage struct {
	User     apiUser      `json:"user"`
	Roles    []string     `json:"roles"`
	Sessions []apiSession `json:"sessions"`
	Apps     []apiApp     `json:"apps"`
	CSRF     string       `json:"csrf"`
	Theme    string       `json:"theme"`
	Profile  apiProfile   `json:"profile"`
	Security apiSecurity  `json:"security"`
	// Attributes are the attributes the user edits, with their values.
	Attributes []apiAttribute `json:"attributes"`
	// Organizations: the realm has organizations (GET /api/v1/account/organizations).
	Organizations bool `json:"organizations"`
	// Impersonation: a console user is signed in as the user (the page hides what they
	// can't change, and shows a banner).
	Impersonation *apiImpersonation `json:"impersonation,omitempty"`
}

// apiProfile is the profile the user edits (unlike apiUser, the email verification too).
type apiProfile struct {
	Name          string `json:"name"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	// Locale is the user's chosen language ("": the browser's); Locales are those offered.
	Locale  string   `json:"locale"`
	Locales []string `json:"locales"`
}

func (s *Server) apiAccountRevokeGrant(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r, sess.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	g, err := s.store.Grant(r.Context(), r.PathValue("id"))
	if err != nil || g.UserID != user.ID {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	if changed, _ := s.store.RevokeGrant(r.Context(), g.ID, user.ID, "revoked_by_user"); changed {
		s.deliveries.poke()
		s.audit(r, store.AuditEvent{Event: "grant_revoked", ClientID: g.ClientID, UserID: user.ID, GrantID: g.ID, Detail: map[string]any{"by": "user"}})
	}
	s.store.ForgetConsent(r.Context(), user.ID, g.ClientID, g.Resource)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiAccountRevokeSession(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r, sess.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	id := r.PathValue("id")
	changed, _ := s.store.RevokeSession(r.Context(), id, user.ID)
	if !changed {
		writeJSON(w, http.StatusNotFound, apiError{Error: "not_found"})
		return
	}
	s.deliveries.poke()
	if id == sess.IDHash {
		s.clearCookie(w, cookieSession)
	}
	s.audit(r, store.AuditEvent{Event: "session_revoked", UserID: user.ID})
	w.WriteHeader(http.StatusNoContent)
}

// apiAccountRevokeOtherSessions signs the user out everywhere but in this browser.
func (s *Server) apiAccountRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r, sess.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	if err := s.store.RevokeOtherSessions(r.Context(), user.ID, sess.IDHash); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	s.deliveries.poke()
	s.audit(r, store.AuditEvent{Event: "session_revoked", UserID: user.ID, Detail: map[string]any{"others": true}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiAccountLogout(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r, sess.CSRF) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "csrf"})
		return
	}
	s.store.RevokeSession(r.Context(), sess.IDHash, "")
	s.deliveries.poke()
	s.clearCookie(w, cookieSession)
	s.audit(r, store.AuditEvent{Event: "logout", UserID: user.ID})
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.uiURL("logged-out", nil)})
}

// apiConfig is what every UI page needs before anything else.
func (s *Server) apiConfig(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.currentSession(r)
	writeJSON(w, http.StatusOK, apiUIConfig{Issuer: s.cfg().Issuer, Theme: s.cfg().UI.Theme, AccountURL: s.cfg().URL("/account"), Captcha: s.captchaFor(r, nil),
		Impersonation: s.impersonationOf(r, sess)})
}

type apiUIConfig struct {
	Issuer     string `json:"issuer"`
	Theme      string `json:"theme"`
	AccountURL string `json:"account_url"`
	// Captcha is for the pages outside an interaction (reset requests, device codes).
	Captcha *apiCaptcha `json:"captcha,omitempty"`
	// Impersonation: the browser is in an impersonation (the UI shows a banner).
	Impersonation *apiImpersonation `json:"impersonation,omitempty"`
}

func (s *Server) signupDomains() []string {
	if s.cfg().Local.Signup == config.SignupDomains {
		return s.cfg().Local.SignupDomains
	}
	return nil
}
