package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/store"
)

// Authentication context classes (acr) and step-up. Levels are configured (acr.levels) and
// reached by what the sign-in's amr holds. An authorization request asks for a level with
// acr_values (voluntary: the strongest the user can reach is tried), or with the claims
// parameter's id_token.acr (essential: the request fails if it can't be reached), and a
// client or resource can require one (require_acr). A session short of the level is stepped
// up: the user is asked for a second factor that reaches it, without starting over.

// acrClaimsRequest is the part of the claims parameter (OpenID Connect Core §5.5) Gatehouse
// reads: acr, in the ID token or user info. Other claims are ignored.
type acrClaimsRequest struct {
	IDToken  *acrMembers `json:"id_token"`
	Userinfo *acrMembers `json:"userinfo"`
}

type acrMembers struct {
	ACR *acrRequest `json:"acr"`
}

// acrRequest is one claim's request: {"essential": true, "value": "x"} or "values": [...].
type acrRequest struct {
	Essential bool     `json:"essential"`
	Value     string   `json:"value"`
	Values    []string `json:"values"`
}

// parseACR reads acr_values and the claims parameter into p. It refuses only what is
// malformed; values that aren't configured levels are dropped (an essential request that
// names none of them fails at sign-in).
func (s *Server) parseACR(p *store.AuthParams, acrValues, claims string) string {
	if !s.cfg().ACREnabled() {
		return "" // not advertised: ignored, as before
	}
	values := strings.Fields(acrValues)
	if claims != "" {
		if len(claims) > 4096 {
			return "claims too long"
		}
		var c acrClaimsRequest
		if err := json.Unmarshal([]byte(claims), &c); err != nil {
			return "claims is not a JSON object"
		}
		for _, m := range []*acrMembers{c.IDToken, c.Userinfo} {
			if m == nil || m.ACR == nil {
				continue
			}
			req := m.ACR.Values
			if m.ACR.Value != "" {
				req = []string{m.ACR.Value}
			}
			if m.ACR.Essential && len(req) > 0 {
				p.ACREssential = true
				values = req // the essential request decides
				break
			}
			if len(values) == 0 {
				values = req
			}
		}
	}
	for _, v := range values {
		if s.cfg().ACRIndex(v) < 0 && !p.ACREssential {
			continue
		}
		if len(p.ACRValues) < 10 && !slices.Contains(p.ACRValues, v) {
			p.ACRValues = append(p.ACRValues, v)
		}
	}
	return ""
}

// requiredACR is the strongest level the client and the resource require, or "".
func (s *Server) requiredACR(cl *client, resource string) string {
	need := cl.RequireACR
	if res := s.cfg().Resource(resource); res != nil && s.cfg().ACRIndex(res.RequireACR) > s.cfg().ACRIndex(need) {
		need = res.RequireACR
	}
	return need
}

// acrTarget says what level the sign-in must or should reach given its amr: "" when it
// already does or nothing is asked; essential when failing to reach it ends the request.
// Of the values asked for, the first one the user reached or can reach is the target.
func (s *Server) acrTarget(ctx context.Context, p *store.AuthParams, cl *client, u *store.User, amr string) (target string, essential bool) {
	if !s.cfg().ACREnabled() {
		return "", false
	}
	if need := s.requiredACR(cl, p.Resource); need != "" && !s.cfg().ACRReached(need, amr) {
		return need, true
	}
	// In order of preference: the first level the sign-in reached, or can reach with a
	// second step, decides.
	for _, v := range p.ACRValues {
		if s.cfg().ACRReached(v, amr) {
			return "", false
		}
		if len(s.stepUpFactors(ctx, u, amr, v)) > 0 {
			return v, p.ACREssential
		}
	}
	if p.ACREssential && len(p.ACRValues) > 0 {
		return p.ACRValues[0], true
	}
	return "", false // voluntary and out of reach: carry on with what the sign-in reached
}

// stepUpFactors are the second factors of u that take a sign-in with amr to level acr.
func (s *Server) stepUpFactors(ctx context.Context, u *store.User, amr, acr string) []string {
	var out []string
	for _, m := range s.factorsAfter(ctx, u, amr) {
		if s.cfg().ACRReached(acr, joinAMR(amr, factorAMR(m))) {
			out = append(out, m)
		}
	}
	return out
}

// offeredFactors are the second steps the interaction's sign-in offers: for a step-up,
// only those that reach the level asked for.
func (s *Server) offeredFactors(ctx context.Context, ix *store.Interaction, u *store.User) []string {
	if su := ix.Params.StepUp; su != nil {
		return s.stepUpFactors(ctx, u, ix.PendingAMR, su.ACR)
	}
	return s.factorsAfter(ctx, u, ix.PendingAMR)
}

// factorsAfter are the second steps u can take after a sign-in with amr. A mailbox that was
// the first step (an emailed code or link) proves nothing more as the second.
func (s *Server) factorsAfter(ctx context.Context, u *store.User, amr string) []string {
	methods, _ := s.secondFactors(ctx, u)
	if slices.Contains(strings.Fields(amr), "email") {
		methods = without(methods, factorEmail)
	}
	return methods
}

// acrVerdict is what a sign-in's level asks of it.
type acrVerdict int

const (
	acrMet    acrVerdict = iota // go on (what is missing, if anything, was voluntary, or is asked for by proceedActions)
	acrStepUp                   // one of the factors must be taken first
	acrUnmet                    // the level is required and out of reach
)

// decideACR says whether a sign-in of u with amr reaches the level the request p, its client
// and its resource ask for (target), and with which second steps it could.
func (s *Server) decideACR(ctx context.Context, p *store.AuthParams, cl *client, u *store.User, amr string) (v acrVerdict, target string, factors []string) {
	target, essential := s.acrTarget(ctx, p, cl, u, amr)
	if target == "" {
		return acrMet, "", nil
	}
	if factors = s.stepUpFactors(ctx, u, amr, target); len(factors) > 0 {
		return acrStepUp, target, factors
	}
	// Where a factor u could set up would reach it, proceedActions asks for one first
	// (acrEnrolment).
	if essential && !s.enrolmentReaches(ctx, u, amr, target) {
		return acrUnmet, target, nil
	}
	return acrMet, target, nil
}

// acrDenied records a sign-in that can't reach the level it must.
func (s *Server) acrDenied(r *http.Request, cl *client, u *store.User, target string) {
	s.audit(r, store.AuditEvent{Event: "login_denied", ClientID: cl.ID, UserID: u.ID, Detail: map[string]any{"reason": "acr", "acr": target}})
}

// steppedUp records a sign-in sent to a second step for a level.
func (s *Server) steppedUp(r *http.Request, cl *client, u *store.User, target string) {
	s.audit(r, store.AuditEvent{Event: "step_up", ClientID: cl.ID, UserID: u.ID, Detail: map[string]any{"acr": target}})
}

// proceedACR steps the session up when the request asks for a level it hasn't reached, and
// reports whether the sign-in may go on.
func (s *Server) proceedACR(w http.ResponseWriter, r *http.Request, ix *store.Interaction, cl *client, u *store.User, sess *store.Session) bool {
	ctx := r.Context()
	p := &ix.Params
	verdict, target, _ := s.decideACR(ctx, p, cl, u, sess.AMR)
	switch verdict {
	case acrMet:
		return true
	case acrUnmet:
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.acrDenied(r, cl, u, target)
		if ix.Kind == "authorize" {
			s.authError(w, r, p, "unmet_authentication_requirements", "the sign-in can't reach acr "+target)
		} else {
			s.errorPage(w, r, "access_denied")
		}
		return false
	}
	if ix.Kind == "authorize" && hasPrompt(p, "none") {
		s.store.CompleteInteraction(ctx, ix.IDHash)
		s.authError(w, r, p, "interaction_required", "a second factor is needed")
		return false
	}
	// A new interaction, with the password (or provider) step taken as done: only the
	// second step is left. Finishing it makes a new session, which the request then uses.
	np := *p
	np.StepUp = &store.StepUp{ACR: target, Method: sess.Upstream}
	nid, nix, err := s.store.CreateInteraction(ctx, ix.Kind, np, ix.BrowserHash, s.cfg().Tokens.InteractionTTL.D())
	if err != nil {
		s.errorPage(w, r, "server_error")
		return false
	}
	if err := s.store.SetInteractionPending(ctx, nix.IDHash, u.ID, sess.AMR); err != nil {
		s.errorPage(w, r, "server_error")
		return false
	}
	s.store.CompleteInteraction(ctx, ix.IDHash)
	s.steppedUp(r, cl, u, target)
	http.Redirect(w, r, s.uiURL("login", url.Values{"i": {nid}}), http.StatusSeeOther)
	return false
}

// enrolmentReaches reports whether a second factor u could set up (none yet) would take a
// sign-in with amr to level acr.
func (s *Server) enrolmentReaches(ctx context.Context, u *store.User, amr, acr string) bool {
	if s.hasEnrolledFactor(ctx, u.ID) || !s.canEnrollFactor(ctx, u) {
		return false
	}
	var could []string
	if s.signsInHere(ctx, u) {
		could = append(could, factorTOTP)
	}
	if s.cfg().PasskeysEnabled() {
		could = append(could, factorPasskey)
	}
	if s.cfg().SMSSecondFactor() {
		could = append(could, factorSMS)
	}
	return slices.ContainsFunc(could, func(m string) bool { return s.cfg().ACRReached(acr, joinAMR(amr, factorAMR(m))) })
}

// acrEnrolment reports whether the interaction's request needs a level only a second factor
// u has yet to set up can reach: then configure_mfa is asked for (for this request only).
func (s *Server) acrEnrolment(ctx context.Context, ix *store.Interaction, u *store.User, amr string) bool {
	if !s.cfg().ACREnabled() {
		return false
	}
	cl, err := s.interactionClient(ctx, ix.Params.ClientID)
	if err != nil {
		return false
	}
	target, essential := s.acrTarget(ctx, &ix.Params, cl, u, amr)
	return target != "" && essential && len(s.stepUpFactors(ctx, u, amr, target)) == 0 && s.enrolmentReaches(ctx, u, amr, target)
}

// acrOf is the level a sign-in with this amr reached, for tokens ("" without levels).
func (s *Server) acrOf(amr string) string {
	if !s.cfg().ACREnabled() {
		return ""
	}
	return s.cfg().ACRFor(amr)
}
