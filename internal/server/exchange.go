package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// Token exchange (RFC 8693). A confidential client exchanges a user's token, issued to a
// client its policy names, for an access token for one of the resources its policy names:
// for itself acting for the user (delegation, with an actor_token and an act claim), or,
// where the policy allows it, as the user (impersonation). The new token belongs to the
// user's grant, so it ends with that grant, and lives no longer than the token exchanged.
// No refresh token is issued: the client exchanges again.

const (
	tokenTypeAccess = "urn:ietf:params:oauth:token-type:access_token"
	tokenTypeID     = "urn:ietf:params:oauth:token-type:id_token"
	// maxActDepth limits act chains (delegation of delegation), which grow every token.
	maxActDepth = 5
)

// exchangeSubject is what a subject_token stands for.
type exchangeSubject struct {
	user     *store.User
	grant    *store.Grant
	clientID string   // the client the token was issued to
	scopes   []string // the scopes it carries
	expiry   int64
	act      *actor // who already acts for the user, from an earlier exchange
}

var errBadSubject = errors.New("invalid token")

func (s *Server) tokenFromExchange(w http.ResponseWriter, r *http.Request, form url.Values, cl *client, bind *cnf) {
	ctx := r.Context()
	pol := cl.Exchange
	if cl.Kind != kindConfig || cl.public || pol == nil {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the client may not use this grant type")
		return
	}
	if rt := form.Get("requested_token_type"); rt != "" && rt != tokenTypeAccess {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "only access tokens are issued")
		return
	}
	subjectToken, subjectType := form.Get("subject_token"), form.Get("subject_token_type")
	if subjectToken == "" || subjectType == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token and subject_token_type are required")
		return
	}
	var sub *exchangeSubject
	var err error
	switch subjectType {
	case tokenTypeAccess:
		sub, err = s.accessSubject(ctx, subjectToken)
	case tokenTypeID:
		sub, err = s.idTokenSubject(ctx, subjectToken)
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "unsupported subject_token_type")
		return
	}
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token is not valid")
		return
	}
	// The policy names the clients whose tokens this one may exchange.
	if !slices.Contains(pol.FromClients, sub.clientID) {
		s.audit(r, store.AuditEvent{Event: "token_exchange_denied", ClientID: cl.ID, UserID: sub.user.ID, GrantID: sub.grant.ID, Detail: map[string]any{"from_client": sub.clientID, "reason": "from_client"}})
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "this client may not exchange that client's tokens")
		return
	}

	// Delegation (an actor) or impersonation (none, where allowed).
	act := sub.act
	actorToken, actorType := form.Get("actor_token"), form.Get("actor_token_type")
	switch {
	case actorToken != "":
		if actorType != tokenTypeAccess {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "actor_token_type must be "+tokenTypeAccess)
			return
		}
		a, ok := s.exchangeActor(ctx, cl, actorToken)
		if !ok {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "actor_token is not valid")
			return
		}
		act = &actor{Subject: a, Act: sub.act}
		if act.depth() > maxActDepth {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "too many actors")
			return
		}
	case actorType != "":
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "actor_token_type without actor_token")
		return
	case !pol.Impersonation:
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "an actor_token is required: this client may not impersonate users")
		return
	}

	res, ok := s.exchangeTarget(w, form, pol)
	if !ok {
		return
	}
	if !s.mayUse(cl, res, sub.user) {
		s.audit(r, store.AuditEvent{Event: "token_exchange_denied", ClientID: cl.ID, UserID: sub.user.ID, Resource: res.URL, GrantID: sub.grant.ID, Detail: map[string]any{"from_client": sub.clientID, "reason": "policy"}})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "this account may not use that resource")
		return
	}
	// The scopes: those of the resource this client is configured with or the user's token
	// carries, plus the identity scopes of the user's token.
	var allowed []string
	for _, sc := range res.Scopes {
		if slices.Contains(cl.ExtraScopes, sc) || slices.Contains(sub.scopes, sc) {
			allowed = append(allowed, sc)
		}
	}
	for _, sc := range []string{"email", "profile", "roles"} {
		if slices.Contains(sub.scopes, sc) && !slices.Contains(allowed, sc) {
			allowed = append(allowed, sc)
		}
	}
	scopes := allowed
	if raw := form.Get("scope"); raw != "" {
		scopes = nil
		for _, sc := range strings.Fields(raw) {
			if !slices.Contains(allowed, sc) {
				writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "scope not available: "+sc)
				return
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
	}

	now := time.Now().Unix()
	exp := min(now+int64(s.cfg().Tokens.AccessTTL.D().Seconds()), sub.expiry)
	if exp <= now {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token is not valid")
		return
	}
	at := AccessClaims{
		Issuer: s.cfg().Issuer, Subject: sub.user.ID, Audience: res.URL, ClientID: cl.ID, Scope: strings.Join(scopes, " "),
		IssuedAt: now, NotBefore: now, Expiry: exp, JTI: store.NewID(), AuthTime: sub.grant.AuthTime, GrantID: sub.grant.ID,
		Cnf: bind, Act: act,
	}
	// The resource's roles and claims; the organization of the user's grant.
	s.fillAccess(r.Context(), &at, s.principalOf(r.Context(), sub.user), cl, res, scopes, sub.grant.OrgID)
	if sub.user.EmailVerified && slices.Contains(scopes, "email") {
		at.Email, at.EmailVerified = sub.user.Email, true
	}
	access, err := s.keys.Sign(keys.TypAccess, at, res.SigningAlg)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	detail := map[string]any{"from_client": sub.clientID, "scope": at.Scope, "subject_token_type": subjectType}
	if act != nil {
		detail["actor"] = act.Subject
	} else {
		detail["impersonation"] = true
	}
	s.audit(r, store.AuditEvent{Event: "token_exchanged", ClientID: cl.ID, UserID: sub.user.ID, Resource: res.URL, GrantID: sub.grant.ID, Detail: detail})
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, tokenResponse{AccessToken: access, TokenType: tokenType(bind), ExpiresIn: exp - now, Scope: at.Scope, IssuedTokenType: tokenTypeAccess})
}

// exchangeTarget is the resource the new token is for: the resource or audience parameter
// (the same thing here: a resource's URL), or the policy's only resource.
func (s *Server) exchangeTarget(w http.ResponseWriter, form url.Values, pol *config.TokenExchange) (*config.Resource, bool) {
	var want []string
	for _, k := range []string{"resource", "audience"} {
		want = append(want, form[k]...)
	}
	if len(want) == 2 && want[0] != want[1] || len(want) > 2 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "only one resource per request is supported")
		return nil, false
	}
	var target string
	switch {
	case len(want) > 0:
		target = want[0]
	case len(pol.Resources) == 1:
		target = pol.Resources[0]
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "the resource or audience parameter is required")
		return nil, false
	}
	res := s.cfg().Resource(target)
	if res == nil || !slices.Contains(pol.Resources, res.URL) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "this client may not get tokens for that resource")
		return nil, false
	}
	return res, true
}

// accessSubject validates a subject_token that is one of our access tokens for a user, as
// introspection would.
func (s *Server) accessSubject(ctx context.Context, token string) (*exchangeSubject, error) {
	c, err := s.verifyAccess(token)
	if err != nil || c.isClientToken() || !s.accessActive(ctx, c) {
		return nil, errBadSubject
	}
	g, err := s.store.Grant(ctx, c.GrantID)
	if err != nil {
		return nil, errBadSubject
	}
	u, err := s.store.User(ctx, c.Subject)
	if err != nil || u.Disabled {
		return nil, errBadSubject
	}
	return &exchangeSubject{user: u, grant: g, clientID: c.ClientID, scopes: strings.Fields(c.Scope), expiry: c.Expiry, act: c.Act}, nil
}

// idTokenSubject validates a subject_token that is one of our ID tokens. It stands for the
// grant it was issued with (the user's live grant with that client, of that sign-in).
func (s *Server) idTokenSubject(ctx context.Context, token string) (*exchangeSubject, error) {
	var c idClaims
	if err := s.keys.Verify(token, keys.TypID, &c); err != nil || c.Issuer != s.cfg().Issuer || c.Expiry < time.Now().Unix() {
		return nil, errBadSubject
	}
	u, err := s.store.User(ctx, c.Subject)
	if err != nil || u.Disabled {
		return nil, errBadSubject
	}
	grants, err := s.store.Grants(ctx, store.GrantFilter{UserID: u.ID, ClientID: c.Audience})
	if err != nil {
		return nil, errBadSubject
	}
	for _, g := range grants {
		if g.AuthTime == c.AuthTime {
			if res := g.Resource; res != "" && s.cfg().Resource(res) == nil {
				return nil, errBadSubject
			}
			return &exchangeSubject{user: u, grant: g, clientID: c.Audience, scopes: g.Scopes, expiry: c.Expiry}, nil
		}
	}
	return nil, errBadSubject
}

// exchangeActor validates an actor_token: an active access token issued to the exchanging
// client itself (its own client credentials token, say). It returns the actor's subject.
func (s *Server) exchangeActor(ctx context.Context, cl *client, token string) (string, bool) {
	c, err := s.verifyAccess(token)
	if err != nil || c.ClientID != cl.ID || !s.accessActive(ctx, c) {
		return "", false
	}
	return c.Subject, true
}
