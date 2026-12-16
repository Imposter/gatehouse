package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

type upstreamClient struct {
	cfg      *config.Upstream
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// upstream returns a ready client for an upstream IdP, discovering it on first use.
// A failed discovery is not cached, so a temporarily unreachable IdP recovers.
func (s *Server) upstream(ctx context.Context, id string) (*upstreamClient, error) {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if u, ok := s.upstreams[id]; ok {
		return u, nil
	}
	uc := s.cfg.Upstream(id)
	if uc == nil {
		return nil, errors.New("unknown upstream")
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
			RedirectURL:  s.cfg.URL("/callback/" + uc.ID),
			Scopes:       uc.Scopes,
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: uc.ClientID}),
	}
	s.upstreams[id] = u
	return u, nil
}

// handleUpstreamLogin starts the login at an upstream IdP for a pending interaction.
func (s *Server) handleUpstreamLogin(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("interaction")
	ix, err := s.store.PendingInteraction(r.Context(), id)
	if err != nil || ix.UserID != "" || ix.Kind == "logout" {
		s.errorPage(w, r, "expired")
		return
	}
	if ix.BrowserHash != store.Hash(cookieValue(r, cookieBrowser)) {
		s.errorPage(w, r, "wrong_browser")
		return
	}
	up, err := s.upstream(r.Context(), r.PathValue("upstream"))
	if err != nil {
		s.log.Error("upstream unavailable", "upstream", r.PathValue("upstream"), "err", err)
		s.errorPage(w, r, "upstream_unavailable")
		return
	}
	state, nonce, verifier := store.NewSecret(), store.NewSecret(), oauth2.GenerateVerifier()
	if err := s.store.SetInteractionUpstream(r.Context(), ix.IDHash, up.cfg.ID, state, nonce, verifier); err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if ix.Kind == "authorize" && (hasPrompt(&ix.Params, "login") || ix.Params.MaxAge != nil) {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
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
}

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
		s.errorPage(w, r, "expired")
		return
	}
	if ix.BrowserHash != store.Hash(cookieValue(r, cookieBrowser)) {
		s.errorPage(w, r, "wrong_browser")
		return
	}
	cl, _ := s.resolveClient(r.Context(), ix.Params.ClientID)
	if q.Get("error") != "" {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		if ix.Kind == "authorize" && cl != nil {
			s.authError(w, r, &ix.Params, "access_denied", "sign-in was cancelled")
			return
		}
		s.errorPage(w, r, "login_cancelled")
		return
	}
	up, err := s.upstream(r.Context(), ix.UpstreamID)
	if err != nil {
		s.errorPage(w, r, "upstream_unavailable")
		return
	}
	ctx := oidc.ClientContext(r.Context(), s.upHTTP)
	tok, err := up.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(ix.UpstreamVerifier))
	if err != nil {
		s.log.Warn("upstream code exchange failed", "upstream", up.cfg.ID, "err", err)
		s.errorPage(w, r, "login_failed")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := up.verifier.Verify(ctx, raw)
	if err != nil || idt.Nonce != ix.UpstreamNonce || ix.UpstreamNonce == "" {
		s.log.Warn("upstream id token rejected", "upstream", up.cfg.ID, "err", err)
		s.errorPage(w, r, "login_failed")
		return
	}
	var claims upstreamClaims
	if err := idt.Claims(&claims); err != nil || claims.Subject == "" {
		s.errorPage(w, r, "login_failed")
		return
	}
	verified := claims.verified()
	email := strings.ToLower(claims.Email)
	if !verified {
		email = "" // only verified addresses are ever used or shown
	}
	user, err := s.store.UpsertUser(r.Context(), &store.User{
		Upstream: up.cfg.ID, UpstreamSub: claims.Subject, Email: email, EmailVerified: verified && email != "",
		Name: claims.Name, Picture: claims.Picture,
	})
	if err != nil {
		s.log.Error("upsert user", "err", err)
		s.errorPage(w, r, "server_error")
		return
	}
	if user.Disabled {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: ix.Params.ClientID, UserID: user.ID, Detail: map[string]any{"reason": "disabled"}})
		if ix.Kind == "authorize" && cl != nil {
			s.authError(w, r, &ix.Params, "access_denied", "this account is disabled")
			return
		}
		s.errorPage(w, r, "access_denied")
		return
	}

	// A new login always gets a new session (no fixation); the old one ends.
	if old := cookieValue(r, cookieSession); old != "" {
		s.store.RevokeSession(r.Context(), store.Hash(old), "")
	}
	sid, sess, err := s.store.CreateSession(r.Context(), user.ID, up.cfg.ID, r.UserAgent(), ipFrom(r.Context()), s.cfg.Tokens.SessionMax.D())
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	s.setCookie(w, cookieSession, sid, s.cfg.Tokens.SessionMax.D())
	if err := s.store.SetInteractionUser(r.Context(), ix.IDHash, user.ID, sess.IDHash); err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	ix.UserID, ix.SessionHash = user.ID, sess.IDHash
	s.audit(r, store.AuditEvent{Event: "login", ClientID: ix.Params.ClientID, UserID: user.ID, Detail: map[string]any{"upstream": up.cfg.ID}})

	switch ix.Kind {
	case "authorize":
		if cl == nil {
			s.errorPage(w, r, "invalid_client")
			return
		}
		// The interaction ID itself isn't known here (only its hash), so the consent page
		// is reached through a fresh, browser-bound interaction carrying the same request.
		nid, nix, err := s.store.CreateInteraction(r.Context(), "authorize", ix.Params, ix.BrowserHash, s.cfg.Tokens.InteractionTTL.D())
		if err != nil {
			s.errorPage(w, r, "server_error")
			return
		}
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		if err := s.store.SetInteractionUser(r.Context(), nix.IDHash, user.ID, sess.IDHash); err != nil {
			s.errorPage(w, r, "server_error")
			return
		}
		nix.UserID, nix.SessionHash = user.ID, sess.IDHash
		s.proceed(w, r, nid, nix, cl, user, sess)
	case "account":
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		http.Redirect(w, r, s.uiURL("account", nil), http.StatusSeeOther)
	default:
		s.errorPage(w, r, "expired")
	}
}

// handleAccountEntry is the account page's front door: sign in first if needed.
func (s *Server) handleAccountEntry(w http.ResponseWriter, r *http.Request) {
	if sess, _ := s.currentSession(r); sess != nil {
		http.Redirect(w, r, s.uiURL("account", nil), http.StatusSeeOther)
		return
	}
	browser := s.browserID(w, r)
	id, _, err := s.store.CreateInteraction(r.Context(), "account", store.AuthParams{ReturnTo: "account"}, store.Hash(browser), s.cfg.Tokens.InteractionTTL.D())
	if err != nil {
		s.errorPage(w, r, "server_error")
		return
	}
	s.startLogin(w, r, id)
}
