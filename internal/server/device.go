package server

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// The device authorization grant (RFC 8628), for devices that can't show a browser (a TV,
// a command-line tool): the device asks for a code pair at /device_authorization, shows
// the user code and the verification URI, and polls the token endpoint; the user opens the
// URI on another device, enters the code, signs in, and approves. The approval page is
// shown whatever the user's saved consents: approving it is what ties the device to the
// account, and someone could have sent the user a code of their own device (RFC 8628
// §5.4). Only first-party clients skip it: for them, entering (or, when the link carried
// the code, confirming) the code and signing in approve the device.

const (
	// devicePollInterval is the minimum time between polls, at first (slow_down adds 5 s).
	devicePollInterval = 5
	// deviceGuessesPerMinute is how many wrong user codes a network may enter a minute.
	deviceGuessesPerMinute = 10
)

func (s *Server) handleDeviceAuthorization(w http.ResponseWriter, r *http.Request) {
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
	cl, ok := s.authenticateClient(w, r, form, s.cfg().URL("/device_authorization"))
	if !ok {
		return
	}
	if !cl.allowsGrant(config.GrantDeviceCode) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the client may not use the device authorization grant")
		return
	}
	var res *config.Resource
	switch vals := form["resource"]; {
	case len(vals) > 1:
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "only one resource per request is supported")
		return
	case len(vals) == 1:
		if res = s.cfg().Resource(vals[0]); res == nil || !cl.mayUseResource(res) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_target", "unknown resource")
			return
		}
	case cl.requiresResource():
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "the resource parameter (RFC 8707) is required")
		return
	}
	scopes, err := s.resolveScopes(cl, res, form.Get("scope"))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}
	d := &store.DeviceCode{ClientID: cl.ID, Scopes: scopes, Interval: devicePollInterval}
	if res != nil {
		d.Resource = res.URL
	}
	ttl := s.cfg().Tokens.DeviceCodeTTL.D()
	deviceCode, userCode, err := s.store.CreateDeviceCode(r.Context(), d, ttl)
	if err != nil {
		s.log.Error("create device code", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.audit(r, store.AuditEvent{Event: "device_code_issued", ClientID: cl.ID, Resource: d.Resource})
	shown := store.FormatUserCode(userCode)
	writeJSON(w, http.StatusOK, deviceAuthorization{
		DeviceCode:              deviceCode,
		UserCode:                shown,
		VerificationURI:         s.cfg().URL("/device"),
		VerificationURIComplete: s.cfg().URL("/device?" + url.Values{"user_code": {shown}}.Encode()),
		ExpiresIn:               int64(ttl.Seconds()),
		Interval:                devicePollInterval,
	})
}

// deviceAuthorization is the device authorization response (RFC 8628 §3.2).
type deviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// handleDevicePage is the verification URI: the UI's code entry page, with the code filled
// in when the link carries one.
func (s *Server) handleDevicePage(w http.ResponseWriter, r *http.Request) {
	q := url.Values{}
	if c := store.NormalizeUserCode(r.URL.Query().Get("user_code")); c != "" {
		q.Set("code", store.FormatUserCode(c))
	}
	http.Redirect(w, r, s.uiURL("device", q), http.StatusSeeOther)
}

// rateKey is one limit and the key a request counts against in it.
type rateKey struct{ name, key string }

// deviceGuessLimits are the limits and keys wrong user codes count against: the source
// network and, for IPv6, the wider allocations around it. They are shared through Redis
// when it is configured, like the request rate limits.
func (s *Server) deviceGuessLimits(ip string) []rateKey {
	out := []rateKey{{"device_guess", sourceKey(ip)}}
	if a, err := netip.ParseAddr(ip); err == nil && a.Unmap().Is6() && !nat64.Contains(a) {
		for _, wd := range wider {
			out = append(out, rateKey{"device_guess" + wd.name, prefixKey(ip, 32, wd.v6)})
		}
	}
	return out
}

// deviceCodeResult answers a user code: where the browser goes next, and which client the
// code is for (the page names it before the user continues with a code that came in a link).
type deviceCodeResult struct {
	Redirect string    `json:"redirect"`
	Client   apiClient `json:"client"`
}

// apiDeviceCode takes the user code someone typed and starts the sign-in and approval for
// its device.
func (s *Server) apiDeviceCode(w http.ResponseWriter, r *http.Request) {
	if !s.publicPOST(w, r) {
		return
	}
	var body struct {
		UserCode string `json:"user_code"`
		Captcha  string `json:"captcha"`
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	keys := captchaKeys(r, "")
	if !s.checkCaptcha(w, r, config.CaptchaDeviceCode, body.Captcha, "", keys) {
		return
	}
	limits := s.deviceGuessLimits(ipFrom(ctx))
	for _, l := range limits {
		if s.rateExhausted(ctx, l.name, l.key) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, apiError{Error: "rate_limited"})
			return
		}
	}
	var d *store.DeviceCode
	if code := store.NormalizeUserCode(body.UserCode); code != "" {
		d, _ = s.store.PendingDeviceByUserCode(ctx, code)
	}
	var cl *client
	if d != nil {
		if c, err := s.resolveClient(ctx, d.ClientID); err == nil && c.allowsGrant(config.GrantDeviceCode) {
			cl = c
		}
	}
	if cl == nil {
		for _, l := range limits {
			s.allowRate(ctx, l.name, l.key)
		}
		s.captchaFailure(ctx, config.CaptchaDeviceCode, keys)
		writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid_code"})
		return
	}
	browser := s.browserID(w, r)
	p := store.AuthParams{ClientID: cl.ID, Scopes: d.Scopes, Resource: d.Resource, DeviceCode: d.DeviceHash}
	id, ix, err := s.store.CreateInteraction(ctx, "device", p, store.Hash(browser), s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
		return
	}
	out := deviceCodeResult{Redirect: s.loginURL(id), Client: apiClient{ID: cl.ID, Name: cl.DisplayName(), Kind: string(cl.Kind), FirstParty: cl.FirstParty}}
	if sess, user := s.currentSession(r); sess != nil {
		if err := s.store.SetInteractionUser(ctx, ix.IDHash, user.ID, sess.IDHash); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "server_error"})
			return
		}
		out.Redirect = s.cfg().URL("/resume?" + url.Values{"interaction": {id}}.Encode())
	}
	writeJSON(w, http.StatusOK, out)
}

// proceedDevice runs once the user is known: policy, then the approval page, or for a
// first-party client the approval itself.
func (s *Server) proceedDevice(w http.ResponseWriter, r *http.Request, interactionID string, ix *store.Interaction, cl *client, u *store.User, sess *store.Session) {
	ctx := r.Context()
	if _, err := s.store.PendingDevice(ctx, ix.Params.DeviceCode); err != nil {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.errorPage(w, r, "expired")
		return
	}
	if !s.mayUse(cl, s.cfg().Resource(ix.Params.Resource), u) {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.store.DecideDevice(ctx, ix.Params.DeviceCode, store.DeviceDecision{UserID: u.ID})
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Resource: ix.Params.Resource})
		s.errorPage(w, r, "access_denied")
		return
	}
	if !s.proceedACR(w, r, ix, cl, u, sess) {
		return
	}
	if !s.proceedActions(w, r, interactionID, ix, u, sess) {
		return
	}
	if cl.Kind == kindConfig && cl.FirstParty {
		if !s.approveDevice(r, ix, cl, u, sess, "first_party") {
			s.errorPage(w, r, "expired")
			return
		}
		http.Redirect(w, r, s.uiURL("device", url.Values{"done": {"approved"}}), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.uiURL("device", url.Values{"i": {interactionID}}), http.StatusSeeOther)
}

// approveDevice ends the interaction and approves its device for the user's session, and
// says whether it did (not if the interaction or the device code was used meanwhile).
// approval is how: "user" on the approval page, "first_party" without it.
func (s *Server) approveDevice(r *http.Request, ix *store.Interaction, cl *client, u *store.User, sess *store.Session, approval string) bool {
	ctx := r.Context()
	p := &ix.Params
	if done, err := s.store.CompleteInteraction(ctx, ix.IDHash); err != nil || !done {
		return false
	}
	decided, err := s.store.DecideDevice(ctx, p.DeviceCode, store.DeviceDecision{
		Approve: true, UserID: u.ID, SessionHash: sess.IDHash, AuthTime: sess.AuthTime, AMR: sess.AMR,
	})
	if err != nil || !decided {
		return false
	}
	s.audit(r, store.AuditEvent{Event: "device_approved", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource, Detail: map[string]any{"approval": approval}})
	return true
}

// apiDeviceDecision records the user's approval or refusal of the device.
func (s *Server) apiDeviceDecision(w http.ResponseWriter, r *http.Request) {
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
	}
	if !decodeBody(w, r, &body) {
		return
	}
	ctx := r.Context()
	if ix.Kind != "device" || ix.UserID == "" {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	cl, err := s.resolveClient(ctx, ix.Params.ClientID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError{Error: "expired"})
		return
	}
	u, err1 := s.store.User(ctx, ix.UserID)
	sess, err2 := s.store.SessionByHash(ctx, ix.SessionHash)
	_, err3 := s.store.PendingDevice(ctx, ix.Params.DeviceCode)
	if err1 != nil || err2 != nil || err3 != nil {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	p := &ix.Params
	if body.Decision != "allow" {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.store.DecideDevice(ctx, p.DeviceCode, store.DeviceDecision{UserID: u.ID})
		s.audit(r, store.AuditEvent{Event: "device_denied", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource})
		writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.uiURL("device", url.Values{"done": {"denied"}})})
		return
	}
	if !s.mayUse(cl, s.cfg().Resource(p.Resource), u) {
		writeJSON(w, http.StatusForbidden, apiError{Error: "access_denied"})
		return
	}
	if !s.approveDevice(r, ix, cl, u, sess, "user") {
		writeJSON(w, http.StatusConflict, apiError{Error: "expired"})
		return
	}
	writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.uiURL("device", url.Values{"done": {"approved"}})})
}

// tokenFromDeviceCode is the device's poll of the token endpoint (RFC 8628 §3.4, §3.5).
func (s *Server) tokenFromDeviceCode(w http.ResponseWriter, r *http.Request, form url.Values, cl *client, bind *cnf) {
	ctx := r.Context()
	d, err := s.store.DeviceByCode(ctx, form.Get("device_code"))
	if err != nil || d.ClientID != cl.ID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid device code")
		return
	}
	if !s.pollApproval(w, r, cl, approval{
		status: d.Status, expiresAt: d.ExpiresAt, used: d.UsedAt != nil, grantID: d.GrantID, userID: d.UserID,
		invalid: "invalid device code", expired: "the device code has expired", denied: "the user did not approve the device",
		reuseEvent: "device_code_reuse_detected", reuseReason: "device_code_reuse",
		poll: func() (bool, error) { return s.store.PollDevice(ctx, d.DeviceHash) },
	}) {
		return
	}
	if !s.requestedResource(form, d.Resource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource does not match the device authorization")
		return
	}
	user, err := s.store.User(ctx, d.UserID)
	if err != nil || !s.mayUse(cl, s.cfg().Resource(d.Resource), user) || (d.Resource != "" && s.cfg().Resource(d.Resource) == nil) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "access is not allowed")
		return
	}
	// Like a code, an approval is only as good as the sign-in that gave it.
	if _, err := s.store.SessionByHash(ctx, d.SessionHash); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the sign-in that approved this device has ended")
		return
	}
	grant, refresh, err := s.store.RedeemDevice(ctx, d, refreshBinding(cl, bind), s.cfg().Tokens.RefreshAbsolute.D(), s.cfg().Tokens.RefreshSliding.D())
	if errors.Is(err, store.ErrNotFound) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid device code")
		return
	}
	if err != nil {
		s.log.Error("redeem device code", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.audit(r, store.AuditEvent{Event: "grant_created", ClientID: cl.ID, UserID: user.ID, Resource: grant.Resource, GrantID: grant.ID, Detail: map[string]any{"via": "device"}})
	if !cl.allowsGrant(config.GrantRefresh) {
		refresh = ""
	}
	s.respondTokens(w, cl, user, grant, grant.Scopes, refresh, "", "", d.AMR, bind)
}

// approval is what the token endpoint knows of a request the user approves elsewhere (a
// device authorization, a CIBA request), and how to answer about it.
type approval struct {
	status           string
	expiresAt        int64
	used             bool
	grantID, userID  string
	invalid, expired string // error descriptions
	denied           string
	reuseEvent       string // audit event of a replay
	reuseReason      string // the grant's revocation reason
	poll             func() (slowDown bool, err error)
}

// pollApproval answers a poll of the token endpoint for a request the user approves
// elsewhere, while it can't get tokens: used already (a replay, which revokes what it
// gave), expired, polled too fast, still pending or denied (RFC 8628 §3.5, CIBA Core §11).
// It reports true when the request is approved and the tokens may be issued.
func (s *Server) pollApproval(w http.ResponseWriter, r *http.Request, cl *client, a approval) bool {
	ctx := r.Context()
	if a.used {
		// Like a replayed authorization code: what was issued from it is revoked.
		if a.grantID != "" {
			s.store.RevokeGrant(ctx, a.grantID, "", a.reuseReason)
			s.deliveries.poke()
		}
		s.audit(r, store.AuditEvent{Event: a.reuseEvent, ClientID: cl.ID, UserID: a.userID, GrantID: a.grantID})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", a.invalid)
		return false
	}
	if a.expiresAt < time.Now().Unix() {
		writeOAuthError(w, http.StatusBadRequest, "expired_token", a.expired)
		return false
	}
	slow, err := a.poll()
	if err != nil {
		s.log.Error("poll", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return false
	}
	if slow {
		writeOAuthError(w, http.StatusBadRequest, "slow_down", "poll less often")
		return false
	}
	switch a.status {
	case store.DevicePending:
		writeOAuthError(w, http.StatusBadRequest, "authorization_pending", "")
		return false
	case store.DeviceDenied:
		writeOAuthError(w, http.StatusBadRequest, "access_denied", a.denied)
		return false
	}
	return true
}
