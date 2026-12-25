package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// Client-initiated backchannel authentication (OpenID Connect CIBA Core 1.0), poll and ping
// modes. A configured, confidential client with the CIBA grant asks at /bc-authorize to
// sign a user in, naming them with login_hint (their email address or Gatehouse ID) or
// id_token_hint (an ID token Gatehouse gave the client). The user is emailed a link, and
// approves or denies on their account page ("Sign-in requests"), where the client's
// binding_message is shown so they can match it with what the client shows them. The
// client polls the token endpoint with the auth_req_id, as a device polls with its device
// code, or in ping mode is notified at its client notification endpoint and then asks.
//
// Privacy: a hint that names nobody (or a user who is disabled, or whom the client's access
// policy doesn't allow) gets the same answer as any other, an auth_req_id, which stays
// authorization_pending until it expires. The spec's unknown_user_id error would tell the
// client which addresses have accounts; this way it learns nothing, and nobody is asked.
// Too many pending requests for one user are answered the same way, without a notification.

const (
	// cibaPollInterval is the minimum time between polls, at first (slow_down adds 5 s).
	cibaPollInterval = 5
	// cibaMaxPending is how many requests may wait for one user at once.
	cibaMaxPending = 5
	// cibaBindingMessageMax is the longest binding_message, in characters.
	cibaBindingMessageMax = 64
	// cibaNotificationTokenMax is the longest client_notification_token.
	cibaNotificationTokenMax = 1024
)

type cibaResponse struct {
	AuthReqID string `json:"auth_req_id"`
	ExpiresIn int64  `json:"expires_in"`
	Interval  int64  `json:"interval"`
}

// cibaParams are the authentication request's parameters, from the form or a signed request.
type cibaParams struct {
	Scope, ClientNotificationToken, LoginHintToken, IDTokenHint, LoginHint, BindingMessage, RequestedExpiry string
	Resource                                                                                                []string
}

func cibaParamsFromForm(f url.Values) cibaParams {
	return cibaParams{
		Scope: f.Get("scope"), ClientNotificationToken: f.Get("client_notification_token"), LoginHintToken: f.Get("login_hint_token"),
		IDTokenHint: f.Get("id_token_hint"), LoginHint: f.Get("login_hint"), BindingMessage: f.Get("binding_message"),
		RequestedExpiry: f.Get("requested_expiry"), Resource: f["resource"],
	}
}

// clientAuthParams are the form parameters that authenticate the client; with a signed
// request, they are all the form may hold besides request.
var clientAuthParams = []string{"client_id", "client_secret", "client_assertion", "client_assertion_type", "request"}

func (s *Server) handleBackchannelAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request")
		return
	}
	for k, v := range form {
		if len(v) > 1 && k != "resource" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "duplicate parameter "+k)
			return
		}
	}
	cl, ok := s.authenticateClient(w, r, form, s.cfg().URL("/bc-authorize"))
	if !ok {
		return
	}
	if !cl.allowsGrant(config.GrantCIBA) || cl.Kind != kindConfig || cl.public {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the client may not use CIBA")
		return
	}
	ctx := r.Context()
	var p cibaParams
	if form.Has("request") {
		for k := range form {
			if !slices.Contains(clientAuthParams, k) {
				writeOAuthError(w, http.StatusBadRequest, "invalid_request", "with a signed request, "+k+" must be inside it")
				return
			}
		}
		if p, err = s.cibaRequestObject(ctx, cl, form.Get("request")); err != nil {
			s.log.Info("signed authentication request refused", "client_id", cl.ID, "reason", err.Error())
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "request: "+err.Error())
			return
		}
	} else if cl.RequireSigned {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "authentication requests must be signed")
		return
	} else {
		p = cibaParamsFromForm(form)
	}

	if !slices.Contains(strings.Fields(p.Scope), "openid") {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "scope must include openid")
		return
	}
	var res *config.Resource
	switch {
	case len(p.Resource) > 1:
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "only one resource per request is supported")
		return
	case len(p.Resource) == 1:
		if res = s.cfg().Resource(p.Resource[0]); res == nil || !cl.mayUseResource(res) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_target", "unknown resource")
			return
		}
	}
	scopes, err := s.resolveScopes(cl, res, p.Scope)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}
	hints := 0
	for _, h := range []string{p.LoginHint, p.IDTokenHint, p.LoginHintToken} {
		if h != "" {
			hints++
		}
	}
	if hints != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "give exactly one of login_hint and id_token_hint")
		return
	}
	if p.LoginHintToken != "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "login_hint_token is not supported: use login_hint or id_token_hint")
		return
	}
	if !validBindingMessage(p.BindingMessage) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_binding_message", "binding_message must be at most 64 printable characters")
		return
	}
	if cl.CIBAMode == store.CIBAPing {
		if t := p.ClientNotificationToken; t == "" || len(t) > cibaNotificationTokenMax || !validBearerToken(t) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_notification_token is required in ping mode (a bearer token of at most 1024 characters)")
			return
		}
	}
	ttl := s.cfg().Tokens.CIBARequestTTL.D()
	if p.RequestedExpiry != "" {
		n, err := strconv.ParseInt(p.RequestedExpiry, 10, 64)
		if err != nil || n <= 0 {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "requested_expiry must be a positive number of seconds")
			return
		}
		ttl = min(ttl, time.Duration(n)*time.Second)
	}
	var user *store.User
	if p.IDTokenHint != "" {
		var c idClaims
		if err := s.keys.Verify(p.IDTokenHint, keys.TypID, &c); err != nil || c.Issuer != s.cfg().Issuer || c.Audience != cl.ID || c.Subject == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "id_token_hint is not an ID token Gatehouse gave this client")
			return
		}
		user, _ = s.store.User(ctx, c.Subject)
	} else {
		user = s.userByLoginHint(ctx, p.LoginHint)
	}
	// Nobody who may sign in to the client: the request is made all the same, for nobody
	// (see the top of this file).
	why := ""
	switch {
	case user == nil:
		why = "unknown_user"
	case user.Disabled:
		why = "user_disabled"
	case !s.mayUse(cl, res, user):
		why = "access_denied"
	default:
		if n, err := s.store.CountPendingCIBA(ctx, user.ID); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
			return
		} else if n >= cibaMaxPending {
			why = "too_many_pending"
		}
	}
	id := store.NewSecret()
	row := &store.CIBARequest{ClientID: cl.ID, Scopes: scopes, BindingMessage: p.BindingMessage, Mode: cl.CIBAMode, Interval: cibaPollInterval}
	if res != nil {
		row.Resource = res.URL
	}
	if why == "" {
		row.UserID = user.ID
	}
	if cl.CIBAMode == store.CIBAPing {
		raw, err := json.Marshal(sealedPing{AuthReqID: id, Token: p.ClientNotificationToken})
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
			return
		}
		row.Notify = s.box.Seal(raw, pingSealContext(cl.ID))
	}
	if err := s.store.CreateCIBA(ctx, id, row, ttl); err != nil {
		s.log.Error("create CIBA request", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	ev := store.AuditEvent{Event: "ciba_requested", ClientID: cl.ID, UserID: row.UserID, Resource: row.Resource}
	if why != "" {
		ev.Detail = map[string]any{"unanswerable": why}
	}
	s.audit(r, ev)
	if why == "" {
		s.notifyCIBA(r, cl, user, p.BindingMessage)
	}
	writeJSON(w, http.StatusOK, cibaResponse{AuthReqID: id, ExpiresIn: int64(ttl.Seconds()), Interval: cibaPollInterval})
}

// userByLoginHint finds the one user a login_hint names: by Gatehouse ID, or by a verified
// email address. Anything else (an unknown or unverified address, or one several accounts
// share) names nobody.
func (s *Server) userByLoginHint(ctx context.Context, hint string) *store.User {
	hint = strings.TrimSpace(hint)
	if hint == "" || len(hint) > 320 {
		return nil
	}
	users, err := s.store.Users(ctx, hint)
	if err != nil {
		return nil
	}
	var found *store.User
	for _, u := range users {
		if u.ID == hint || (u.EmailVerified && strings.EqualFold(u.Email, hint)) {
			if found != nil {
				return nil
			}
			found = u
		}
	}
	return found
}

// validBindingMessage: short, printable, one line.
func validBindingMessage(m string) bool {
	if !utf8.ValidString(m) || utf8.RuneCountInString(m) > cibaBindingMessageMax {
		return false
	}
	for _, r := range m {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// validBearerToken: the b64token syntax of RFC 6750 §2.1, so it fits an Authorization header.
func validBearerToken(t string) bool {
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/=", c) >= 0) {
			return false
		}
	}
	return true
}

// notifyCIBA emails the user that a client asks to sign them in, with a link to the page
// where they decide.
func (s *Server) notifyCIBA(r *http.Request, cl *client, u *store.User, binding string) {
	if u.Email == "" || !u.EmailVerified {
		return
	}
	m := s.mailText(nil, u) // the client's request says nothing of the user's language
	intro := m.T("mail.ciba.intro", "client", cl.DisplayName())
	if binding != "" {
		intro = m.T("mail.ciba.intro_code", "client", cl.DisplayName(), "code", binding)
	}
	s.sendMail(r, mailSecurity, u.Email, letter{
		text:    m,
		Subject: m.T("mail.ciba.subject", "client", cl.DisplayName()),
		Intro:   intro,
		Action:  m.T("mail.ciba.action"),
		Link:    s.cfg().URL("/account") + "#sign-in-requests",
		Note:    m.T("mail.ciba.note", "duration", m.duration(s.cfg().Tokens.CIBARequestTTL.D())),
	})
}

// cibaRequestClaims are a signed authentication request (CIBA Core §7.1.1).
type cibaRequestClaims struct {
	jwt.Claims
	Scope                   string     `json:"scope"`
	ClientNotificationToken string     `json:"client_notification_token"`
	LoginHintToken          string     `json:"login_hint_token"`
	IDTokenHint             string     `json:"id_token_hint"`
	LoginHint               string     `json:"login_hint"`
	BindingMessage          string     `json:"binding_message"`
	RequestedExpiry         flexString `json:"requested_expiry"`
	Resource                stringList `json:"resource"`
}

// cibaRequestObject checks a signed authentication request of client cl: signed with one
// of its keys, iss the client, aud Gatehouse, and exp, iat, nbf and jti all present (the
// jti used once).
func (s *Server) cibaRequestObject(ctx context.Context, cl *client, raw string) (cibaParams, error) {
	var none cibaParams
	if strings.Count(raw, ".") != 2 {
		return none, errors.New("only signed (JWS) requests are supported")
	}
	tok, err := jwt.ParseSigned(raw, keys.Supported)
	if err != nil || len(tok.Headers) != 1 {
		return none, errors.New("not a JWS signed with an asymmetric algorithm")
	}
	if t, ok := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string); ok && !strings.EqualFold(strings.TrimPrefix(strings.ToLower(t), "application/"), "jwt") {
		return none, errors.New("typ must be JWT")
	}
	if cl.JWKS == nil && cl.JWKSURI == "" {
		return none, errors.New("the client has no registered keys to sign requests with")
	}
	var c cibaRequestClaims
	if err := s.verifyClientSigned(ctx, cl, tok, &c); err != nil {
		return none, err
	}
	if c.Issuer != cl.ID {
		return none, errors.New("iss must be the client_id")
	}
	if len(c.Audience) == 0 || !slices.Contains([]string(c.Audience), s.cfg().Issuer) {
		return none, errors.New("aud must be the issuer")
	}
	if c.Expiry == nil || c.IssuedAt == nil || c.NotBefore == nil || c.ID == "" {
		return none, errors.New("exp, iat, nbf and jti are required")
	}
	now := time.Now()
	exp, nbf := c.Expiry.Time(), c.NotBefore.Time()
	switch {
	case now.After(exp.Add(requestObjectLeeway)):
		return none, errors.New("expired")
	case exp.After(now.Add(requestObjectMaxLife + requestObjectLeeway)):
		return none, errors.New("exp is too far in the future")
	case nbf.After(now.Add(requestObjectLeeway)) || nbf.Before(now.Add(-requestObjectMaxLife)):
		return none, errors.New("nbf is in the future or too long ago")
	case c.IssuedAt.Time().After(now.Add(requestObjectLeeway)):
		return none, errors.New("issued in the future")
	case len(c.ID) > 512:
		return none, errors.New("jti is too long")
	}
	fresh, err := s.store.UseJTI(ctx, store.JTIRequest, cl.ID, c.ID, exp.Add(requestObjectLeeway).Unix())
	if err != nil {
		return none, err
	}
	if !fresh {
		return none, errors.New("jti was already used")
	}
	return cibaParams{
		Scope: c.Scope, ClientNotificationToken: c.ClientNotificationToken, LoginHintToken: c.LoginHintToken, IDTokenHint: c.IDTokenHint,
		LoginHint: c.LoginHint, BindingMessage: c.BindingMessage, RequestedExpiry: string(c.RequestedExpiry), Resource: c.Resource,
	}, nil
}

// tokenFromCIBA is the client's token request with an auth_req_id (CIBA Core §10.1, §11).
func (s *Server) tokenFromCIBA(w http.ResponseWriter, r *http.Request, form url.Values, cl *client, bind *cnf) {
	ctx := r.Context()
	c, err := s.store.CIBAByID(ctx, form.Get("auth_req_id"))
	if err != nil || c.ClientID != cl.ID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid auth_req_id")
		return
	}
	if !s.pollApproval(w, r, cl, approval{
		status: c.Status, expiresAt: c.ExpiresAt, used: c.UsedAt != nil, grantID: c.GrantID, userID: c.UserID,
		invalid: "invalid auth_req_id", expired: "the auth_req_id has expired", denied: "the user denied the request",
		reuseEvent: "ciba_reuse_detected", reuseReason: "auth_req_id_reuse",
		poll: func() (bool, error) { return s.store.PollCIBA(ctx, c.IDHash) },
	}) {
		return
	}
	if !s.requestedResource(form, c.Resource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource does not match the authentication request")
		return
	}
	user, err := s.store.User(ctx, c.UserID)
	if err != nil || !s.mayUse(cl, s.cfg().Resource(c.Resource), user) || (c.Resource != "" && s.cfg().Resource(c.Resource) == nil) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "access is not allowed")
		return
	}
	// Like a device's, an approval is only as good as the sign-in that gave it.
	if _, err := s.store.SessionByHash(ctx, c.SessionHash); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the sign-in that approved this request has ended")
		return
	}
	grant, refresh, err := s.store.RedeemCIBA(ctx, c, refreshBinding(cl, bind), s.cfg().Tokens.RefreshAbsolute.D(), s.cfg().Tokens.RefreshSliding.D())
	if errors.Is(err, store.ErrNotFound) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid auth_req_id")
		return
	}
	if err != nil {
		s.log.Error("redeem CIBA request", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.audit(r, store.AuditEvent{Event: "grant_created", ClientID: cl.ID, UserID: user.ID, Resource: grant.Resource, GrantID: grant.ID, Detail: map[string]any{"via": "ciba"}})
	if !cl.allowsGrant(config.GrantRefresh) {
		refresh = ""
	}
	s.respondTokens(w, cl, user, grant, grant.Scopes, refresh, "", "", c.AMR, bind)
}

// ---- the account page's sign-in requests ------------------------------------------------------

type apiCIBARequest struct {
	ID             string       `json:"id"`
	Client         apiClient    `json:"client"`
	BindingMessage string       `json:"binding_message,omitempty"`
	Scopes         []string     `json:"scopes"`
	Resource       *apiResource `json:"resource,omitempty"`
	CreatedAt      int64        `json:"created_at"`
	ExpiresAt      int64        `json:"expires_at"`
	// What approving needs that this sign-in lacks: "reauth" (a recent sign-in) or "mfa"
	// (a sign-in with a second factor).
	Needs string `json:"needs,omitempty"`
}

type apiCIBAList struct {
	Requests  []apiCIBARequest `json:"requests"`
	ReauthURL string           `json:"reauth_url"`
}

type apiDecision struct {
	Decision string `json:"decision"`
}

// cibaNeeds says what the session lacks for approving cl's requests, or "".
func (s *Server) cibaNeeds(cl *client, sess *store.Session) string {
	switch {
	case cl.CIBAMFA && !slices.Contains(strings.Fields(sess.AMR), "mfa"):
		return "mfa"
	case cl.CIBARecentLogin && !s.recentAuth(sess):
		return "reauth"
	}
	return ""
}

func (s *Server) apiAccountCIBA(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountSession(w, r)
	if !ok {
		return
	}
	pending, err := s.store.PendingCIBA(r.Context(), user.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	out := apiCIBAList{Requests: []apiCIBARequest{}, ReauthURL: s.cfg().URL("/account?reauth=1")}
	for _, c := range pending {
		cl, err := s.resolveClient(r.Context(), c.ClientID)
		if err != nil || !cl.allowsGrant(config.GrantCIBA) {
			continue
		}
		item := apiCIBARequest{
			ID: c.IDHash, Client: apiClient{ID: cl.ID, Name: cl.DisplayName(), Kind: string(cl.Kind), FirstParty: cl.FirstParty},
			BindingMessage: c.BindingMessage, Scopes: c.Scopes, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, Needs: s.cibaNeeds(cl, sess),
		}
		if res := s.cfg().Resource(c.Resource); res != nil {
			item.Resource = &apiResource{URL: res.URL, Name: res.DisplayName()}
		}
		out.Requests = append(out.Requests, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// apiAccountCIBADecision records the user's approval or denial of one of their sign-in
// requests, and pings a ping mode client.
func (s *Server) apiAccountCIBADecision(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.accountChange(w, r, false)
	if !ok || s.impersonating(w, sess) { // nobody approves for the user
		return
	}
	var body apiDecision
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	idHash := r.PathValue("id")
	var c *store.CIBARequest
	if pending, err := s.store.PendingCIBA(ctx, user.ID); err == nil {
		for _, x := range pending {
			if x.IDHash == idHash {
				c = x
			}
		}
	}
	if c == nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	cl, err := s.resolveClient(ctx, c.ClientID)
	if err != nil || !cl.allowsGrant(config.GrantCIBA) {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	approve := body.Decision == "allow"
	if approve {
		if !s.mayUse(cl, s.cfg().Resource(c.Resource), user) {
			writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
			return
		}
		switch s.cibaNeeds(cl, sess) {
		case "mfa":
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "mfa_required", LoginURL: s.cfg().URL("/account?reauth=1")})
			return
		case "reauth":
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "reauth_required", LoginURL: s.cfg().URL("/account?reauth=1")})
			return
		}
	}
	decided, err := s.store.DecideCIBA(ctx, c.IDHash, store.DeviceDecision{
		Approve: approve, UserID: user.ID, SessionHash: sess.IDHash, AuthTime: sess.AuthTime, AMR: sess.AMR,
	})
	if err != nil || !decided {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	event := "ciba_denied"
	if approve {
		event = "ciba_approved"
	}
	s.audit(r, store.AuditEvent{Event: event, ClientID: cl.ID, UserID: user.ID, Resource: c.Resource})
	if c.Mode == store.CIBAPing && len(c.Notify) > 0 {
		// Delivered while the request lasts: after that the client could only be told it
		// expired.
		valid := time.Until(time.Unix(c.ExpiresAt, 0))
		if err := s.store.EnqueueDelivery(ctx, &store.Delivery{Kind: store.DeliverCIBAPing, ClientID: cl.ID, Subject: user.ID, Body: c.Notify}, valid); err != nil {
			s.dbWarn("CIBA ping not queued (the client can still poll)", err)
		}
		s.deliveries.poke()
	}
	w.WriteHeader(http.StatusNoContent)
}
