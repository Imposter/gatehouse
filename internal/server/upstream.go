package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

type upstreamClient struct {
	cfg      *config.Upstream
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier // nil for a plain OAuth 2.0 upstream
	http     *http.Client
}

// upstream returns a ready client for an upstream IdP, discovering it on first use.
// A failed discovery is not cached, so a temporarily unreachable IdP recovers.
func (s *Server) upstream(ctx context.Context, id string) (*upstreamClient, error) {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if u, ok := s.upstreams[id]; ok {
		return u, nil
	}
	uc := s.cfg().Upstream(id)
	if uc == nil || uc.IsSAML() {
		return nil, errors.New("unknown OAuth upstream")
	}
	if uc.IsApple() {
		u := s.appleUpstream(uc)
		s.upstreams[id] = u
		return u, nil
	}
	if uc.IsOAuth2() {
		u := s.oauth2Upstream(uc)
		s.upstreams[id] = u
		return u, nil
	}
	ctx = oidc.ClientContext(ctx, s.upHTTP)
	provider, err := oidc.NewProvider(ctx, uc.Issuer)
	if err != nil {
		return nil, err
	}
	u := &upstreamClient{
		cfg: uc,
		oauth: &oauth2.Config{
			ClientID:     uc.ClientID,
			ClientSecret: uc.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  s.cfg().URL("/callback/" + uc.ID),
			Scopes:       uc.Scopes,
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: uc.ClientID}),
		http:     s.upHTTP,
	}
	s.upstreams[id] = u
	return u, nil
}

// handleUpstreamLogin starts the login at an upstream IdP for a pending interaction.
func (s *Server) handleUpstreamLogin(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("interaction")
	ix, err := s.store.PendingInteraction(r.Context(), id)
	if err != nil || ix.UserID != "" || ix.Kind == "logout" {
		s.refuseSignIn(w, r, "expired", "", "no sign-in in progress with this interaction (expired, finished, or never started)")
		return
	}
	if ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		s.refuseSignIn(w, r, "wrong_browser", ix.Params.ClientID, "the sign-in was started in another browser")
		return
	}
	if uc := s.cfg().Upstream(r.PathValue("upstream")); uc != nil && uc.IsSAML() {
		s.samlUpstreamLogin(w, r, ix, uc)
		return
	}
	up, err := s.upstream(r.Context(), r.PathValue("upstream"))
	if err != nil {
		s.log.Error("upstream unavailable", "upstream", r.PathValue("upstream"), "err", err)
		s.refuseSignIn(w, r, "upstream_unavailable", ix.Params.ClientID, "upstream "+truncate(r.PathValue("upstream"), 64)+" is unavailable: "+err.Error())
		return
	}
	state, nonce, verifier := store.NewSecret(), store.NewSecret(), oauth2.GenerateVerifier()
	if err := s.store.SetInteractionUpstream(r.Context(), ix.IDHash, up.cfg.ID, state, nonce, verifier); err != nil {
		s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "recording the upstream sign-in failed")
		return
	}
	if up.cfg.IsApple() {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, appleLoginURL(up, state, nonce), http.StatusSeeOther)
		return
	}
	var opts []oauth2.AuthCodeOption
	if up.cfg.UsePKCE() {
		opts = append(opts, oauth2.S256ChallengeOption(verifier))
	}
	if up.cfg.IsOAuth2() {
		// No ID token, so no nonce, and no prompt or max_age: they are OpenID Connect
		// parameters a plain OAuth 2.0 provider doesn't define. (So such a sign-in never
		// confirms an email link: see handleUpstreamCallback.)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, up.oauth.AuthCodeURL(state, opts...), http.StatusSeeOther)
		return
	}
	opts = append(opts, oidc.Nonce(nonce))
	// A fresh sign-in asked of Gatehouse (prompt=login: re-authentication, a sign-in to
	// confirm an email link) is asked of the provider too, so a provider session already in
	// the browser can't stand in for the person in front of it.
	if hasPrompt(&ix.Params, "login") || (ix.Kind == "authorize" && ix.Params.MaxAge != nil) {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
		if ix.Params.ConfirmEmail != "" {
			// And max_age=0, so the provider must report when it signed the person in
			// (auth_time), which the callback checks.
			opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"))
		}
	} else if hasPrompt(&ix.Params, "select_account") {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, up.oauth.AuthCodeURL(state, opts...), http.StatusSeeOther)
}

type upstreamClaims struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified any    `json:"email_verified"` // bool, or "true" from some IdPs
	Name          string `json:"name"`
	Picture       string `json:"picture"`
	AuthTime      int64  `json:"auth_time"`
}

// freshSignIn is how recent a provider's auth_time must be for a sign-in that had to be
// fresh (one confirming an email link).
const freshSignIn = 10 * time.Minute

func (c *upstreamClaims) verified() bool {
	switch v := c.EmailVerified.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	}
	return false
}

// handleUpstreamCallback finishes the upstream login, signs the user in, and continues
// the interaction that started it.
func (s *Server) handleUpstreamCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ix, err := s.store.InteractionByUpstreamState(r.Context(), q.Get("state"))
	if err != nil || ix.UpstreamID != r.PathValue("upstream") {
		s.refuseSignIn(w, r, "expired", "", "the upstream's answer matches no sign-in in progress (expired, finished, or an unknown state)")
		return
	}
	if uc := s.cfg().Upstream(ix.UpstreamID); uc != nil && uc.IsApple() {
		s.refuseSignIn(w, r, "login_failed", ix.Params.ClientID, "upstream "+uc.ID+" answers with a POST, not a GET")
		return
	}
	s.upstreamAnswered(w, r, ix, upstreamAnswer{code: q.Get("code"), err: q.Get("error")})
}

// upstreamAnswer is what an OAuth upstream sent the browser back with.
type upstreamAnswer struct {
	code, err string
	// name is the display name, where it comes beside the answer (Apple).
	name string
}

// upstreamAnswered finishes a sign-in with an upstream's answer, in the browser that started
// it.
func (s *Server) upstreamAnswered(w http.ResponseWriter, r *http.Request, ix *store.Interaction, answer upstreamAnswer) {
	if ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		s.refuseSignIn(w, r, "wrong_browser", ix.Params.ClientID, "the upstream sign-in was started in another browser")
		return
	}
	cl, _ := s.interactionClient(r.Context(), ix.Params.ClientID)
	if answer.err != "" {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		if ix.Kind == "authorize" && cl != nil {
			s.authError(w, r, &ix.Params, "access_denied", "sign-in was cancelled")
			return
		}
		s.refuseSignIn(w, r, "login_cancelled", ix.Params.ClientID, "upstream "+ix.UpstreamID+" answered error="+truncate(answer.err, 64))
		return
	}
	up, err := s.upstream(r.Context(), ix.UpstreamID)
	if err != nil {
		s.refuseSignIn(w, r, "upstream_unavailable", ix.Params.ClientID, "upstream "+ix.UpstreamID+" is unavailable: "+err.Error())
		return
	}
	ctx := oidc.ClientContext(r.Context(), up.http)
	var exchange []oauth2.AuthCodeOption
	oauth := *up.oauth
	if up.cfg.IsApple() {
		if oauth.ClientSecret, err = s.appleClientSecret(up.cfg); err != nil {
			s.log.Error("signing Apple's client secret", "upstream", up.cfg.ID, "err", err)
			s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "signing the client secret for upstream "+up.cfg.ID+" failed")
			return
		}
	} else if up.cfg.UsePKCE() {
		exchange = append(exchange, oauth2.VerifierOption(ix.UpstreamVerifier))
	}
	tok, err := oauth.Exchange(ctx, answer.code, exchange...)
	if err != nil {
		s.log.Warn("upstream code exchange failed", "upstream", up.cfg.ID, "err", err)
		s.refuseSignIn(w, r, "login_failed", ix.Params.ClientID, "the code exchange with upstream "+up.cfg.ID+" failed")
		return
	}
	var profile *store.Profile
	if up.cfg.IsOAuth2() {
		profile, err = s.oauth2Profile(ctx, up, tok)
		if err != nil {
			s.log.Warn("upstream user info rejected", "upstream", up.cfg.ID, "err", err)
			s.refuseSignIn(w, r, "login_failed", ix.Params.ClientID, "upstream "+up.cfg.ID+"'s user info was rejected")
			return
		}
		if ix.Params.ConfirmEmail != "" {
			// A plain OAuth 2.0 provider can't be asked for a fresh sign-in or say when it
			// signed the person in, so it confirms no email link.
			s.log.Warn("oauth2 upstream sign-in can't be fresh; email link not confirmed by it", "upstream", up.cfg.ID)
			ix.Params.ConfirmEmail = ""
		}
	} else if profile = s.oidcProfile(ctx, w, r, up, tok, ix); profile == nil {
		return
	}
	if up.cfg.IsApple() {
		profile.Name, profile.NameOnce = answer.name, true
		if tok.RefreshToken != "" {
			// Kept only to revoke it when the account is deleted.
			profile.Token = s.box.seal([]byte(tok.RefreshToken), upstreamTokenContext(up.cfg.ID))
		}
	}
	s.upstreamSignedIn(w, r, ix, cl, up.cfg.ID, profile)
}

// upstreamSignedIn finishes a sign-in (or link) at an upstream provider once its answer
// is verified: profile is who signed in there.
func (s *Server) upstreamSignedIn(w http.ResponseWriter, r *http.Request, ix *store.Interaction, cl *client, upstreamID string, profile *store.Profile) {
	if ix.Kind == "link" {
		s.finishLink(w, r, ix, profile)
		return
	}
	user, created, err := s.store.LoginIdentityCreated(r.Context(), profile)
	if err != nil {
		s.log.Error("recording sign-in", "err", err)
		s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "recording the sign-in failed")
		return
	}
	if created {
		s.audit(r, store.AuditEvent{Event: "user_created", ClientID: ix.Params.ClientID, UserID: user.ID, Detail: map[string]any{"upstream": upstreamID}})
	}
	if ix.Kind == "authorize" && cl == nil {
		s.refuseSignIn(w, r, "invalid_client", ix.Params.ClientID, "the client is no longer known")
		return
	}
	target, err := s.finishLogin(w, r, "", ix, user, upstreamID, "fed")
	if errors.Is(err, errLoginRefused) {
		if ix.Kind == "authorize" {
			s.authError(w, r, &ix.Params, "access_denied", "this account is disabled")
			return
		}
		s.refuseSignIn(w, r, "access_denied", ix.Params.ClientID, "the account is disabled")
		return
	}
	if err != nil {
		s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "finishing the sign-in failed")
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// oidcProfile verifies an OpenID Connect upstream's ID token and returns who signed in. On
// failure it writes the error page and returns nil.
func (s *Server) oidcProfile(ctx context.Context, w http.ResponseWriter, r *http.Request, up *upstreamClient, tok *oauth2.Token, ix *store.Interaction) *store.Profile {
	raw, _ := tok.Extra("id_token").(string)
	idt, err := up.verifier.Verify(ctx, raw)
	if err != nil || idt.Nonce != ix.UpstreamNonce || ix.UpstreamNonce == "" {
		s.log.Warn("upstream id token rejected", "upstream", up.cfg.ID, "err", err)
		s.refuseSignIn(w, r, "login_failed", ix.Params.ClientID, "upstream "+up.cfg.ID+"'s ID token was rejected (signature, issuer, audience, expiry or nonce)")
		return nil
	}
	var claims upstreamClaims
	if err := idt.Claims(&claims); err != nil || claims.Subject == "" {
		s.refuseSignIn(w, r, "login_failed", ix.Params.ClientID, "upstream "+up.cfg.ID+"'s ID token has no subject")
		return nil
	}
	if ix.Params.ConfirmEmail != "" && time.Since(time.Unix(claims.AuthTime, 0)) > freshSignIn {
		// The provider didn't sign the person in afresh (or won't say when it did), so a
		// provider session someone else left in this browser could be answering. The
		// sign-in goes ahead, but confirms nothing: the page asks for a sign-in again.
		s.log.Warn("upstream sign-in not fresh; email link not confirmed by it", "upstream", up.cfg.ID)
		ix.Params.ConfirmEmail = ""
	}
	verified := claims.verified()
	email := strings.ToLower(claims.Email)
	if !verified {
		email = "" // only verified addresses are ever used or shown
	}
	p := &store.Profile{
		Upstream: up.cfg.ID, Subject: claims.Subject, Email: email, EmailVerified: verified && email != "",
		Name: claims.Name, Picture: claims.Picture,
	}
	// The claims claim mappers use, kept with the sign-in.
	if keep := s.cfg().KeptUpstreamClaims(); len(keep) > 0 {
		var raw json.RawMessage
		if idt.Claims(&raw) == nil {
			if up.cfg.IsApple() {
				raw = appleClaims(raw)
			}
			p.Claims = store.KeepClaims(raw, keep)
		}
	}
	return p
}

// handleAccountEntry is the account page's front door: sign in first if needed.
// ?reauth=1 asks for a fresh sign-in (before a sensitive change); ?signup=1 opens sign-up.
func (s *Server) handleAccountEntry(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	reauth, signup := q.Get("reauth") == "1", q.Get("signup") == "1"
	if sess, _ := s.currentSession(r); sess != nil && !reauth && !signup {
		http.Redirect(w, r, s.uiURL("account", nil), http.StatusSeeOther)
		return
	}
	browser := s.browserID(w, r)
	p := store.AuthParams{ReturnTo: "account"}
	if reauth {
		p.Prompt = "login"
	}
	id, _, err := s.store.CreateInteraction(r.Context(), "account", p, store.Hash(browser), s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	if signup {
		http.Redirect(w, r, s.uiURL("signup", url.Values{"i": {id}}), http.StatusSeeOther)
		return
	}
	s.startLogin(w, r, id)
}
