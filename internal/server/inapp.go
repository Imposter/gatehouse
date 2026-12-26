package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// In-app sign-in (clients[].in_app_sign_in): an operator's own native app signs people in on
// its own screens, through the authorization challenge endpoint of OAuth 2.0 for First-Party
// Applications (draft-ietf-oauth-first-party-apps-04). The app posts an authorization
// request and then what the user enters, one step at a time. Until the sign-in is complete
// each answer is an error that says what is needed next; then it is an authorization code,
// which the app redeems at the token endpoint like any other. What the app can't do on its
// own screens (a provider, a captcha, terms to accept) is sent to the browser flow with
// redirect_to_web.
//
// The draft leaves what the app sends and is told to the server: auth_method, username,
// password, otp and credential, and step, methods, reason, code_sent and passkey, are
// Gatehouse's (docs/in-app-sign-in.md).
//
// The steps are the sign-in page's own (signin.go), and so are the decisions once the user
// is known (mayUse, decideACR, interactionActions, decideOrg): this file only talks to the app.
//
// auth_session is the ID of an interaction, as the sign-in page's is, but bound to the DPoP
// key of the app that started it instead of a browser's cookie. It ends with the sign-in.

const (
	authorizeChallengePath = "/authorize-challenge"

	// maxChallengeRequests is how many requests one auth_session may make: plenty for
	// someone who mistypes, and an end to a session used for guessing. (The account's and the
	// network's limits hold guesses back whatever the session.)
	maxChallengeRequests = 40
	countChallenge       = "auth_session"

	// inAppCodeLeeway is how much longer than its code an in-app sign-in's session lives.
	inAppCodeLeeway = 30 * time.Second
)

// First steps an app can take (auth_method). The second steps are the factors' names.
const (
	methodPassword  = "password"
	methodEmailCode = "email_code"
	methodPasskey   = factorPasskey // the first step, or the second
)

// Challenge error codes, from the draft.
const (
	errInsufficientAuthorization = "insufficient_authorization"
	errRedirectToWeb             = "redirect_to_web"
	errInvalidSession            = "invalid_session"
)

// The steps an app can be asked for.
const (
	stepSignIn       = "sign_in"
	stepSecondFactor = "second_factor"
)

// challengeEndpoint is the authorization challenge endpoint for the discovery document: ""
// when no client may use it.
func (s *Server) challengeEndpoint() string {
	if !s.cfg().InAppSignIn() {
		return ""
	}
	return s.cfg().URL(authorizeChallengePath)
}

// challengeCode is the answer to a complete sign-in (draft §5.2.1).
type challengeCode struct {
	Code string `json:"authorization_code"`
}

// challengeError is every other answer (draft §5.2.2).
type challengeError struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
	AuthSession string `json:"auth_session,omitempty"`
	// With redirect_to_web: the pushed request to continue with in the browser, when the app
	// gave a redirect_uri.
	RequestURI string `json:"request_uri,omitempty"`
	ExpiresIn  int64  `json:"expires_in,omitempty"`
	// With insufficient_authorization: the step to take (sign_in or second_factor) and the
	// auth_methods that take it.
	Step    string   `json:"step,omitempty"`
	Methods []string `json:"methods,omitempty"`
	// Reason is why the last request didn't complete the step, or why the browser is needed.
	Reason string `json:"reason,omitempty"`
	// CodeSent is the auth_method whose code was just sent.
	CodeSent string `json:"code_sent,omitempty"`
	// Passkey is the WebAuthn request options to sign.
	Passkey *protocol.CredentialAssertion `json:"passkey,omitempty"`
}

// challenge is one request to the authorization challenge endpoint.
type challenge struct {
	s    *Server
	w    http.ResponseWriter
	r    *http.Request
	form url.Values
	cl   *client
	ix   *store.Interaction
	id   string // the auth_session
	wa   *webauthn.WebAuthn
}

func (s *Server) handleAuthorizeChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	// For native apps only: a page's script can't keep a password from other scripts, and a
	// redirect costs it nothing (draft §9.8). Browsers name the page's origin; apps don't.
	if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
		writeOAuthError(w, http.StatusForbidden, "invalid_request", "in-app sign-in is not for browsers: use the authorization endpoint")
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
	ctx := r.Context()
	c := &challenge{s: s, w: w, r: r, form: form, id: form.Get("auth_session")}
	// A follow-up request may leave the client out: its auth_session says which it is. (It is
	// authenticated all the same.)
	if c.id != "" {
		if c.ix, err = s.store.PendingInteraction(ctx, c.id); err != nil || c.ix.Kind != kindInApp {
			c.invalidSession()
			return
		}
		if _, _, basic := r.BasicAuth(); !basic && !form.Has("client_id") && !form.Has("client_assertion") {
			form.Set("client_id", c.ix.Params.ClientID)
		}
	}
	cl, ok := s.authenticateClient(w, r, form, s.cfg().URL(authorizeChallengePath))
	if !ok {
		return
	}
	c.cl = cl
	if !cl.InApp || !cl.allowsGrant(config.GrantAuthCode) {
		s.noteRefusal(r, "unauthorized_client", cl.ID, "the client may not sign people in in the app (in_app_sign_in)")
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "in-app sign-in is not enabled for this client")
		return
	}
	// The app's key: every request proves it, so an auth_session is no use to anyone else,
	// and the code and the tokens are bound to it too (draft §9.5.1, §9.6.1).
	proof, derr := s.checkDPoP(r, authorizeChallengePath, "")
	if derr == nil && proof == nil {
		derr = &dpopError{"invalid_dpop_proof", "in-app sign-in needs a DPoP proof with every request"}
	}
	if derr != nil {
		s.writeDPoPError(w, derr)
		return
	}
	s.setDPoPNonce(w)
	if c.wa, err = s.inAppPasskeys(cl); err != nil {
		s.log.Error("in-app passkeys", "client_id", cl.ID, "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	// App attestation: every request carries it, like the proof. A first one without it goes on
	// in the browser (start); with report, whatever is found is only recorded.
	attestation := ""
	if cl.Attestation != nil {
		aerr := s.checkAttestation(r, cl, proof.JKT)
		if aerr != nil && cl.Attestation.Required() && (c.id != "" || !aerr.missing) {
			aerr.write(w)
			return
		}
		attestation = attestationResult(aerr)
	}
	if c.id == "" {
		c.start(proof.JKT, attestation)
		return
	}
	if c.ix.Params.ClientID != cl.ID || c.ix.Params.DPoPJKT != proof.JKT {
		c.invalidSession()
		return
	}
	s.countFailure(ctx, countChallenge, c.ix.IDHash, s.cfg().Tokens.InteractionTTL.D())
	if s.failureCount(ctx, countChallenge, c.ix.IDHash, s.cfg().Tokens.InteractionTTL.D()) > maxChallengeRequests {
		s.store.CompleteInteraction(ctx, c.ix.IDHash)
		c.invalidSession()
		return
	}
	if !c.keepAttestation(attestation) {
		return
	}
	c.step()
}

// keepAttestation records what a follow-up request's app proved. A sign-in counts as attested
// only if every request was. It reports false once it has answered.
func (c *challenge) keepAttestation(now string) bool {
	was := c.ix.Params.Attestation
	if c.cl.Attestation.Required() && was != attestationVerified {
		// Started while nothing was required of the app: from the start, then.
		c.s.store.CompleteInteraction(c.r.Context(), c.ix.IDHash)
		c.invalidSession()
		return false
	}
	if was != attestationVerified || now == "" || now == attestationVerified {
		return true
	}
	c.ix.Params.Attestation = now
	if err := c.s.store.SetInteractionParams(c.r.Context(), c.ix.IDHash, c.ix.Params); err != nil {
		c.s.log.Error("record attestation", "err", err)
		c.failed()
		return false
	}
	return true
}

// inAppPasskeys takes the client's passkey answers: those from its own app, not a page's.
// nil when it has none.
func (s *Server) inAppPasskeys(cl *client) (*webauthn.WebAuthn, error) {
	if !s.cfg().PasskeysEnabled() || len(cl.PasskeyOrigins) == 0 {
		return nil, nil
	}
	return s.webAuthnFor(cl.PasskeyOrigins)
}

// start takes an authorization request (and perhaps the first step with it). Its parameters
// are those of /authorize. redirect_uri is optional: nothing is redirected, but with it a
// sign-in that must go on in the browser gets a request_uri to go on with.
func (c *challenge) start(jkt, attestation string) {
	s, w, r := c.s, c.w, c.r
	refuse := func(code, desc string) { writeOAuthError(w, http.StatusBadRequest, code, desc) }
	if c.form.Has("request") || c.form.Has("request_uri") {
		refuse("invalid_request", "request and request_uri are not supported here")
		return
	}
	redirectURI := ""
	if asked := c.form.Get("redirect_uri"); asked != "" {
		var ok bool
		if redirectURI, ok = c.cl.registeredRedirect(asked); !ok {
			refuse("invalid_request", "redirect_uri is not one the client registered")
			return
		}
	}
	p, perr := s.authRequestParams(c.cl, c.form, redirectURI)
	switch {
	case perr != nil:
		refuse(perr.code, perr.desc)
		return
	case p.CodeChallenge == "": // (pkce: optional is for the browser flow)
		refuse("invalid_request", "PKCE code_challenge is required")
		return
	case p.DPoPJKT != "" && p.DPoPJKT != jkt:
		refuse("invalid_dpop_proof", "dpop_jkt does not match the DPoP proof's key")
		return
	case hasPrompt(p, "none"):
		refuse("login_required", "there is no session to sign in with")
		return
	}
	p.DPoPJKT, p.Attestation = jkt, attestation
	// No browser has the empty cookie this hash is of, so no page can load the interaction
	// (its kind isn't one they take either).
	id, ix, err := s.store.CreateInteraction(r.Context(), kindInApp, *p, "", s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		s.log.Error("create interaction", "err", err)
		c.failed()
		return
	}
	c.id, c.ix = id, ix
	if attestation == attestationMissing && c.cl.Attestation.Required() {
		c.toBrowser(nil, "attestation")
		return
	}
	if hasPrompt(p, "consent") {
		c.toBrowser(nil, "consent")
		return
	}
	c.step()
}

// step does what the request asks for with auth_method: checks what the user entered, or
// sends a code or a passkey challenge. Without one it says what is needed.
func (c *challenge) step() {
	s, r, ix := c.s, c.r, c.ix
	method, otp := c.form.Get("auth_method"), c.form.Get("otp")
	step, methods := c.offered()
	if method == "" || len(methods) == 0 {
		c.ask(challengeError{})
		return
	}
	if !slices.Contains(methods, method) {
		c.ask(challengeError{Reason: "method_unavailable"})
		return
	}
	var st signInStep
	switch {
	case method == methodPasskey && c.form.Get("credential") == "":
		st = s.passkeyBeginStep(r, ix, c.wa)
	case method == methodPasskey:
		st = s.passkeyFinishStep(r, ix, c.wa, []byte(c.form.Get("credential")))
	case step == stepSignIn && method == methodPassword:
		// A captcha that is due can't be shown in the app: passwordStep says so, and the
		// sign-in goes on in the browser.
		st = s.passwordStep(r, ix, c.form.Get("username"), c.form.Get("password"), "")
	case step == stepSignIn && otp == "":
		st = s.emailCodeStep(r, ix, c.form.Get("username"), "")
	case step == stepSignIn:
		st = s.emailVerifyStep(r, ix, otp)
	case otp == "" && (method == factorEmail || method == factorSMS):
		st = s.sendCodeStep(r, ix, method)
	default:
		st = s.codeStep(r, ix, method, otp)
	}
	c.answer(method, st)
}

// offered is the step the sign-in is at, and the methods the app can take it with.
func (c *challenge) offered() (step string, methods []string) {
	s, ctx := c.s, c.r.Context()
	if c.ix.PendingUserID == "" {
		if s.cfg().LocalEnabled() || s.cfg().DirectoryPasswords() {
			methods = append(methods, methodPassword)
		}
		if s.cfg().EmailSignIn() && s.mailer != nil {
			methods = append(methods, methodEmailCode)
		}
		if c.wa != nil {
			methods = append(methods, methodPasskey)
		}
		return stepSignIn, methods
	}
	if u, err := s.pendingUser(c.r, c.ix); err == nil {
		methods = s.offeredFactors(ctx, c.ix, u)
	}
	if c.wa == nil {
		methods = without(methods, factorPasskey)
	}
	return stepSecondFactor, methods
}

// answer tells the app what its step came to.
func (c *challenge) answer(method string, st signInStep) {
	switch {
	case st.user != nil:
		c.signedIn(st)
	case st.provider != "":
		c.toBrowser(nil, "provider")
	case st.err != "":
		c.refused(st)
	default:
		var out challengeError
		switch next := st.next.(type) {
		case apiLoginStep: // the second step, or an address to confirm first
			if next.Stage == "check_email" {
				out.Reason = "email_unverified"
			}
		case apiEmailCodeStep, apiCodeSent:
			out.CodeSent = method
		case *protocol.CredentialAssertion:
			out.Passkey = next
		}
		c.ask(out)
	}
}

// refused answers a step that was refused: most can be tried again, some go on in the
// browser, and some end the sign-in.
func (c *challenge) refused(st signInStep) {
	switch st.err {
	case captchaRequired, captchaFailed, captchaUnavailable:
		c.toBrowser(nil, "captcha")
	case "provisioned_account": // (said only to someone who knows the password)
		c.toBrowser(nil, "provider")
	case "expired":
		c.invalidSession()
	case "access_denied", "signup_closed":
		c.denied("this account may not sign in")
	case "server_error":
		c.failed()
	case "temporarily_unavailable":
		writeOAuthError(c.w, http.StatusServiceUnavailable, "temporarily_unavailable", "try again later")
	default:
		if st.status == http.StatusTooManyRequests && st.err == "rate_limited" {
			c.w.Header().Set("Retry-After", "5")
		}
		c.ask(challengeError{Reason: st.err})
	}
}

// ask answers that the sign-in needs more: out, with the step the sign-in is at now. One the
// app has no method for goes on in the browser.
func (c *challenge) ask(out challengeError) {
	ix, err := c.s.store.PendingInteraction(c.r.Context(), c.id) // as the step left it
	if err != nil {
		c.invalidSession()
		return
	}
	c.ix = ix
	out.Step, out.Methods = c.offered()
	if len(out.Methods) == 0 {
		u, _ := c.s.pendingUser(c.r, ix)
		c.toBrowser(u, "no_method")
		return
	}
	out.Error, out.AuthSession = errInsufficientAuthorization, c.id
	writeJSON(c.w, http.StatusForbidden, out)
}

// signedIn finishes a sign-in whose steps are all right: the same policy as in the browser
// flow (proceed), then the code.
func (c *challenge) signedIn(st signInStep) {
	s, r, ix, cl, u := c.s, c.r, c.ix, c.cl, st.user
	ctx, p := r.Context(), &c.ix.Params
	if !s.mayUse(cl, s.cfg().Resource(p.Resource), u) { // (a disabled account too)
		s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Resource: p.Resource})
		c.denied("this account may not use this application")
		return
	}
	switch verdict, target, _ := s.decideACR(ctx, p, cl, u, st.amr); verdict {
	case acrUnmet:
		s.acrDenied(r, cl, u, target)
		c.end()
		writeOAuthError(c.w, http.StatusBadRequest, "unmet_authentication_requirements", "the sign-in can't reach acr "+target)
		return
	case acrStepUp:
		np := *p
		np.StepUp = &store.StepUp{ACR: target, Method: st.method}
		if s.store.SetInteractionParams(ctx, ix.IDHash, np) != nil || s.store.SetInteractionPending(ctx, ix.IDHash, u.ID, st.amr) != nil {
			c.failed()
			return
		}
		s.steppedUp(r, cl, u, target)
		c.ask(challengeError{})
		return
	}
	if len(s.interactionActions(ctx, ix, u, &store.Session{AMR: st.amr})) > 0 {
		c.toBrowser(u, "required_actions")
		return
	}
	switch d := s.decideOrg(ctx, cl, p, u, st.method); {
	case d.failed:
		c.failed()
		return
	case d.denied != "":
		s.orgDenied(r, cl, u)
		c.denied(d.denied)
		return
	case d.pick: // (an app that knows the organization names it in the request)
		c.toBrowser(u, "organization")
		return
	case d.provider != "":
		c.toBrowser(u, "provider")
		return
	default:
		p.OrgID = d.orgID
	}
	// Consent isn't asked for: only first-party clients get here, and unlike a redirect the
	// code can't reach another program (skipsConsent).
	if done, err := s.store.CompleteInteraction(ctx, ix.IDHash); err != nil || !done {
		c.invalidSession()
		return
	}
	// The session backs the code until it is redeemed, so a password reset meanwhile ends it.
	// It isn't a browser's: nobody is given its ID, it signs nobody in to another app, and
	// it ends by itself. What lasts is the app's grant.
	_, sess, err := s.store.CreateSession(ctx, u.ID, st.method, st.amr, r.UserAgent(), ipFrom(ctx), s.cfg().Tokens.CodeTTL.D()+inAppCodeLeeway)
	if err != nil {
		c.failed()
		return
	}
	s.recordLogin(r, ix, u, st.method, st.amr)
	code, err := s.newCode(r, p, cl, u, sess)
	if err != nil {
		c.failed()
		return
	}
	writeJSON(c.w, http.StatusOK, challengeCode{Code: code})
}

// ---- the ways a sign-in in the app ends without a code --------------------------------------

func (c *challenge) end() {
	c.s.store.CompleteInteraction(context.WithoutCancel(c.r.Context()), c.ix.IDHash)
}

// toBrowser sends the app to the browser flow, for reason. u is the user, once their first
// step was right. The browser signs them in from the start: a link that carried a half-done
// sign-in could be sent to someone else. It asks for that sign-in even if it has a session,
// which may be another person's than the one at the app; only where nobody has said who they
// are yet does its session do.
func (c *challenge) toBrowser(u *store.User, reason string) {
	s := c.s
	c.end()
	if u != nil {
		s.audit(c.r, store.AuditEvent{Event: "login_continued_in_browser", ClientID: c.cl.ID, UserID: u.ID, Detail: map[string]any{"reason": reason}})
	}
	out := challengeError{Error: errRedirectToWeb, Description: "continue the sign-in in the browser", Reason: reason}
	if p := c.ix.Params; p.RedirectURI != "" {
		p.StepUp, p.OrgID, p.PickOrg, p.Attestation = nil, "", false, ""
		if named := u != nil || reason == "captcha" || reason == "provider"; named && !hasPrompt(&p, "login") {
			p.Prompt = strings.TrimSpace(p.Prompt + " login")
		}
		pushed, err := s.putPushed(c.r.Context(), &p)
		if err != nil {
			s.log.Error("store pushed request", "err", err)
			c.failed()
			return
		}
		out.RequestURI, out.ExpiresIn = pushed.RequestURI, pushed.ExpiresIn
	}
	writeJSON(c.w, http.StatusForbidden, out)
}

func (c *challenge) denied(desc string) {
	c.end()
	writeOAuthError(c.w, http.StatusBadRequest, "access_denied", desc)
}

func (c *challenge) invalidSession() {
	writeOAuthError(c.w, http.StatusBadRequest, errInvalidSession, "unknown, finished or expired auth_session: start again")
}

func (c *challenge) failed() {
	writeOAuthError(c.w, http.StatusInternalServerError, "server_error", "")
}
