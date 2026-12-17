package server

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"

	"github.com/Imposter/gatehouse/internal/keys"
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

func (s *Server) checkCSRF(r *http.Request, expected string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		iu, _ := url.Parse(s.cfg.Issuer)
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
	out := make([]apiProvider, 0, len(s.cfg.Upstreams))
	for _, up := range s.cfg.Upstreams {
		out = append(out, apiProvider{ID: up.ID, Name: up.Name, LoginURL: s.cfg.URL("/login/" + up.ID + "?" + url.Values{"interaction": {interactionID}}.Encode())})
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
	out := map[string]any{"theme": s.cfg.UI.Theme}
	var cl *client
	if ix.Params.ClientID != "" {
		cl, _ = s.resolveClient(r.Context(), ix.Params.ClientID)
		if cl == nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		out["client"] = apiClient{ID: cl.ID, Name: cl.DisplayName(), Host: cl.Host, Kind: string(cl.Kind), FirstParty: cl.FirstParty}
	}
	res := s.cfg.Resource(ix.Params.Resource)
	out["theme"] = s.themeFor(cl, res)
	switch {
	case ix.Kind == "logout":
		out["stage"] = "logout"
		out["csrf"] = ix.CSRF
	case ix.UserID == "" && ix.PendingUserID != "":
		out["stage"] = "mfa"
		out["methods"] = s.mfaMethods(r.Context(), ix.PendingUserID)
		out["csrf"] = ix.CSRF
	case ix.UserID == "":
		out["stage"] = "login"
		out["providers"] = s.providers(id)
		out["csrf"] = ix.CSRF
		out["reauth"] = hasPrompt(&ix.Params, "login") && ix.Kind == "account"
		out["local"] = map[string]any{
			"enabled":             s.cfg.LocalEnabled(),
			"signup":              s.cfg.LocalEnabled() && s.cfg.Local.Signup != "invite",
			"signup_domains":      s.signupDomains(),
			"forgot":              s.cfg.LocalEnabled() && s.mailer != nil,
			"password_min_length": s.cfg.Local.PasswordMinLength,
		}
		out["passkeys"] = s.cfg.PasskeysEnabled()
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
		out["stage"] = "device"
		out["user"] = toAPIUser(u)
		out["scopes"] = ix.Params.Scopes
		out["csrf"] = ix.CSRF
		if res != nil {
			out["resource"] = apiResource{URL: res.URL, Name: res.DisplayName()}
		}
	case ix.Kind == "authorize":
		u, err := s.store.User(r.Context(), ix.UserID)
		if err != nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
			return
		}
		redirect, _ := url.Parse(ix.Params.RedirectURI)
		out["stage"] = "consent"
		out["user"] = toAPIUser(u)
		out["scopes"] = ix.Params.Scopes
		out["redirect_host"] = redirect.Hostname()
		out["loopback"] = isLoopbackRedirect(ix.Params.RedirectURI)
		out["csrf"] = ix.CSRF
		if res != nil {
			out["resource"] = apiResource{URL: res.URL, Name: res.DisplayName()}
		}
	default:
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiConsent(w http.ResponseWriter, r *http.Request) {
	ix, ok := s.interaction(w, r)
	if !ok {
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
	if ix.Kind != "authorize" || ix.UserID == "" {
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
		writeJSON(w, http.StatusOK, map[string]string{"redirect": s.clientRedirectURL(p.RedirectURI, p.State, authErrorParams("access_denied", ""))})
		return
	}
	if !s.mayUse(cl, s.cfg.Resource(p.Resource), u) {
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
	writeJSON(w, http.StatusOK, map[string]string{"redirect": target})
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
	hint, postLogout, state, clientID := form.Get("id_token_hint"), form.Get("post_logout_redirect_uri"), form.Get("state"), form.Get("client_id")
	var hinted *idClaims
	if hint != "" {
		var c idClaims
		if err := s.keys.Verify(hint, keys.TypID, &c); err == nil && c.Issuer == s.cfg.Issuer {
			hinted = &c
			if clientID == "" {
				clientID = c.Audience
			} else if clientID != c.Audience {
				s.errorPage(w, r, "invalid_request")
				return
			}
		}
	}
	if postLogout != "" {
		cl, err := s.resolveClient(r.Context(), clientID)
		if err != nil || !slices.Contains(cl.PostLogoutRedirectURIs, postLogout) {
			s.errorPage(w, r, "invalid_redirect_uri")
			return
		}
	}
	sess, user := s.currentSession(r)
	if hinted != nil && (sess == nil || (hinted.SessionID != "" && len(sess.IDHash) >= 32 && sess.IDHash[:32] == hinted.SessionID)) {
		if sess != nil {
			s.store.RevokeSession(r.Context(), sess.IDHash, "")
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
	id, _, err := s.store.CreateInteraction(r.Context(), "logout", store.AuthParams{ClientID: clientID, RedirectURI: postLogout, State: state}, store.Hash(browser), s.cfg.Tokens.InteractionTTL.D())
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
		s.audit(r, store.AuditEvent{Event: "logout", ClientID: ix.Params.ClientID, UserID: user.ID})
	}
	s.clearCookie(w, cookieSession)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": s.afterLogout(ix.Params.RedirectURI, ix.Params.State)})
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
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "login_required", LoginURL: s.cfg.URL("/account")})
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
		if res := s.cfg.Resource(g.Resource); res != nil {
			app.Resource = &apiResource{URL: res.URL, Name: res.DisplayName()}
		}
		apps = append(apps, app)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":     toAPIUser(user),
		"roles":    s.rolesFor(user),
		"sessions": outSessions,
		"apps":     apps,
		"csrf":     sess.CSRF,
		"theme":    s.cfg.UI.Theme,
		"profile": map[string]any{
			"name":           user.Name,
			"email":          user.Email,
			"email_verified": user.EmailVerified,
		},
		"security": s.accountSecurity(r, sess, user),
	})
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
	if id == sess.IDHash {
		s.clearCookie(w, cookieSession)
	}
	s.audit(r, store.AuditEvent{Event: "session_revoked", UserID: user.ID})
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
	s.clearCookie(w, cookieSession)
	s.audit(r, store.AuditEvent{Event: "logout", UserID: user.ID})
	writeJSON(w, http.StatusOK, map[string]string{"redirect": s.uiURL("logged-out", nil)})
}

// apiConfig is what every UI page needs before anything else.
func (s *Server) apiConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"issuer": s.cfg.Issuer, "theme": s.cfg.UI.Theme, "account_url": s.cfg.URL("/account")})
}

func (s *Server) signupDomains() []string {
	if s.cfg.Local.Signup == "domains" {
		return s.cfg.Local.SignupDomains
	}
	return nil
}
