package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/Imposter/gatehouse/internal/store"
	"github.com/Imposter/gatehouse/internal/upstream"
	"github.com/Imposter/gatehouse/internal/upstream/providers"
)

// Signing in with an upstream provider: what is the same for all of them. How each provider
// is talked to is in internal/upstream. (SAML upstreams are in saml_sp.go, and meet these in
// upstreamSignedIn.)

// upstream returns the provider for an upstream, made on first use. One that can't be made (an
// issuer that can't be discovered now) is not remembered, so it recovers.
func (s *Server) upstream(ctx context.Context, id string) (upstream.Provider, error) {
	s.upMu.Lock()
	defer s.upMu.Unlock()
	if p, ok := s.upstreams[id]; ok {
		return p, nil
	}
	uc := s.cfg().Upstream(id)
	if uc == nil || uc.IsSAML() {
		return nil, errors.New("unknown OAuth upstream")
	}
	p, err := providers.New(ctx, uc, providers.Options{RedirectURL: s.cfg().URL("/callback/" + uc.ID), HTTP: s.upHTTP, AppleURL: s.appleURL})
	if err != nil {
		return nil, err
	}
	s.upstreams[id] = p
	return p, nil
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
	upID := r.PathValue("upstream")
	if uc := s.cfg().Upstream(upID); uc != nil && uc.IsSAML() {
		s.samlUpstreamLogin(w, r, ix, uc)
		return
	}
	p, err := s.upstream(r.Context(), upID)
	if err != nil {
		s.log.Error("upstream unavailable", "upstream", upID, "err", err)
		s.refuseSignIn(w, r, "upstream_unavailable", ix.Params.ClientID, "upstream "+truncate(upID, 64)+" is unavailable: "+err.Error())
		return
	}
	req := upstream.Request{State: store.NewSecret(), Nonce: store.NewSecret(), Verifier: oauth2.GenerateVerifier(), Ask: upstreamAsk(ix)}
	if err := s.store.SetInteractionUpstream(r.Context(), ix.IDHash, upID, req.State, req.Nonce, req.Verifier); err != nil {
		s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "recording the upstream sign-in failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, p.LoginURL(req), http.StatusSeeOther)
}

// upstreamAsk is what a sign-in asks of the person at the provider. A fresh sign-in asked of
// Gatehouse (prompt=login: re-authentication, a sign-in to confirm an email link) is asked of
// the provider too, so a provider session already in the browser can't stand in for the person
// in front of it.
func upstreamAsk(ix *store.Interaction) upstream.Ask {
	switch {
	case hasPrompt(&ix.Params, "login") || (ix.Kind == "authorize" && ix.Params.MaxAge != nil):
		if ix.Params.ConfirmEmail != "" {
			return upstream.AskFreshTime // the callback checks it
		}
		return upstream.AskFresh
	case hasPrompt(&ix.Params, "select_account"):
		return upstream.AskAccount
	}
	return upstream.AskNothing
}

// freshSignIn is how recently a provider must say it signed the person in, for a sign-in that
// had to be fresh (one confirming an email link).
const freshSignIn = 10 * time.Minute

// handleUpstreamCallback receives a provider's answer in the redirect back.
func (s *Server) handleUpstreamCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ix, ok := s.upstreamInteraction(w, r, q.Get("state"))
	if !ok {
		return
	}
	p, err := s.upstream(r.Context(), ix.UpstreamID)
	if err != nil {
		s.refuseSignIn(w, r, "upstream_unavailable", ix.Params.ClientID, "upstream "+ix.UpstreamID+" is unavailable: "+err.Error())
		return
	}
	if _, posts := p.(upstream.FormPoster); posts {
		s.refuseSignIn(w, r, "login_failed", ix.Params.ClientID, "upstream "+ix.UpstreamID+" answers with a POST, not a GET")
		return
	}
	s.upstreamAnswered(w, r, ix, p, upstream.Answer{Code: q.Get("code"), Error: q.Get("error")})
}

// upstreamInteraction finds the sign-in a provider's answer is for, by its state.
func (s *Server) upstreamInteraction(w http.ResponseWriter, r *http.Request, state string) (*store.Interaction, bool) {
	ix, err := s.store.InteractionByUpstreamState(r.Context(), state)
	if err != nil || ix.UpstreamID != r.PathValue("upstream") {
		s.refuseSignIn(w, r, "expired", "", "the upstream's answer matches no sign-in in progress (expired, finished, or an unknown state)")
		return nil, false
	}
	return ix, true
}

// upstreamAnswered finishes a sign-in with a provider's answer, in the browser that started
// it.
func (s *Server) upstreamAnswered(w http.ResponseWriter, r *http.Request, ix *store.Interaction, p upstream.Provider, answer upstream.Answer) {
	if ix.BrowserHash != store.Hash(s.cookieValue(r, cookieBrowser)) {
		s.refuseSignIn(w, r, "wrong_browser", ix.Params.ClientID, "the upstream sign-in was started in another browser")
		return
	}
	cl, _ := s.interactionClient(r.Context(), ix.Params.ClientID)
	if answer.Error != "" {
		s.store.CompleteInteraction(r.Context(), ix.IDHash)
		if ix.Kind == "authorize" && cl != nil {
			s.authError(w, r, &ix.Params, "access_denied", "sign-in was cancelled")
			return
		}
		s.refuseSignIn(w, r, "login_cancelled", ix.Params.ClientID, "upstream "+ix.UpstreamID+" answered error="+truncate(answer.Error, 64))
		return
	}
	id, err := p.Identify(r.Context(), answer, upstream.Request{Nonce: ix.UpstreamNonce, Verifier: ix.UpstreamVerifier})
	if err != nil {
		reason := "failed"
		if ref := (*upstream.Refusal)(nil); errors.As(err, &ref) {
			reason = ref.Reason
		}
		s.log.Warn("upstream sign-in refused", "upstream", ix.UpstreamID, "err", err)
		s.refuseSignIn(w, r, "login_failed", ix.Params.ClientID, "upstream "+ix.UpstreamID+": "+reason)
		return
	}
	if id.Warning != nil {
		s.log.Warn("upstream sign-in incomplete", "upstream", ix.UpstreamID, "err", id.Warning)
	}
	if ix.Params.ConfirmEmail != "" && time.Since(id.AuthTime) > freshSignIn {
		// The provider didn't sign the person in afresh, or can't say when it did, so a
		// provider session someone else left in this browser could be answering. The sign-in
		// goes ahead, but confirms nothing: the page asks for a sign-in again.
		s.log.Warn("upstream sign-in not fresh; email link not confirmed by it", "upstream", ix.UpstreamID)
		ix.Params.ConfirmEmail = ""
	}
	s.upstreamSignedIn(w, r, ix, cl, ix.UpstreamID, s.upstreamProfile(ix.UpstreamID, p, id))
}

// upstreamProfile is what is stored of who signed in.
func (s *Server) upstreamProfile(upstreamID string, p upstream.Provider, id *upstream.Identity) *store.Profile {
	out := &store.Profile{Upstream: upstreamID, Subject: id.Subject, Name: id.Name, NameOnce: id.NameOnce, Picture: id.Picture}
	if email := strings.ToLower(strings.TrimSpace(id.Email)); id.EmailVerified && strings.Contains(email, "@") {
		out.Email, out.EmailVerified = email, true // only verified addresses are ever used or shown
	}
	// The claims claim mappers use, kept with the sign-in.
	if keep := s.cfg().KeptUpstreamClaims(); len(keep) > 0 && len(id.Claims) > 0 {
		out.Claims = store.KeepClaims(id.Claims, keep)
	}
	if _, revokes := p.(upstream.Revoker); revokes && id.RefreshToken != "" {
		out.Token = s.box.Seal([]byte(id.RefreshToken), upstreamTokenContext(upstreamID))
	}
	return out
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
