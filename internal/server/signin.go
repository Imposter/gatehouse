package server

import (
	"net/http"
	"net/url"

	"github.com/Imposter/gatehouse/internal/store"
)

// The steps of a sign-in (a password, an emailed code, a second factor, a passkey) are
// functions that take the interaction and what the user entered and say what came of it, a
// signInStep. Who asked and how they are answered is the caller's business: the sign-in
// page's API (login.go, emailcode.go) answers with JSON, a session cookie and where the
// browser goes next, and an app that signs people in on its own screens (inapp.go) with an
// authorization challenge. Every check a step makes (rate limits, lockout, captcha, account
// state) is in the step, so neither way in can skip one the other has.

// signInStep is what one step of a sign-in came to: refused, sent elsewhere, another step to
// take, or signed in.
type signInStep struct {
	// Refused: the HTTP status and error code of the UI's API.
	status int
	err    string
	busy   bool // no hash slot was free: nothing was checked or counted
	// provider is the upstream whose sign-in the typed address must use instead (home realm
	// discovery).
	provider string
	// next is the step that comes next (or was just taken: a code was sent).
	next any // apiLoginStep, apiEmailCodeStep or apiCodeSent
	// Signed in: who, the session's sign-in method, and its amr.
	user        *store.User
	method, amr string
}

func refuseStep(status int, code string) signInStep { return signInStep{status: status, err: code} }

func stepExpired() signInStep { return refuseStep(http.StatusConflict, "expired") }

func stepFailed() signInStep {
	return refuseStep(http.StatusInternalServerError, "server_error")
}

func stepDone(u *store.User, method, amr string) signInStep {
	return signInStep{user: u, method: method, amr: amr}
}

// writeStep answers a sign-in API call with what its step came to.
func (s *Server) writeStep(w http.ResponseWriter, r *http.Request, ix *store.Interaction, st signInStep) {
	switch {
	case st.err != "":
		st.writeRefusal(w)
	case st.provider != "":
		writeJSON(w, http.StatusOK, apiRedirect{Redirect: s.providerURL(st.provider, r.PathValue("id"))})
	case st.user != nil:
		s.loginDone(w, r, ix, st.user, st.method, st.amr)
	default:
		writeJSON(w, http.StatusOK, st.next)
	}
}

func (st *signInStep) writeRefusal(w http.ResponseWriter) {
	if st.busy {
		writeBusy(w)
		return
	}
	writeJSON(w, st.status, apiError{Error: st.err})
}

// providerURL starts the interaction's sign-in at an upstream provider.
func (s *Server) providerURL(upstreamID, interactionID string) string {
	return s.cfg().URL("/login/" + upstreamID + "?" + url.Values{"interaction": {interactionID}}.Encode())
}

// secondStep records that the interaction's first step was right for u, and asks for the
// second. methods are those offered.
func (s *Server) secondStep(r *http.Request, ix *store.Interaction, u *store.User, amr string, methods []string) signInStep {
	if err := s.store.SetInteractionPending(r.Context(), ix.IDHash, u.ID, amr); err != nil {
		return stepFailed()
	}
	return signInStep{next: apiLoginStep{Stage: "mfa", Methods: methods}}
}

// pendingUser is the user who took the interaction's first step; ErrNotFound when nobody
// has, or their account is gone.
func (s *Server) pendingUser(r *http.Request, ix *store.Interaction) (*store.User, error) {
	if ix.PendingUserID == "" {
		return nil, store.ErrNotFound
	}
	return s.store.User(r.Context(), ix.PendingUserID)
}

// kindInApp is an interaction of an app that signs people in on its own screens (inapp.go).
// Its ID is the app's auth_session; no browser has it.
const kindInApp = "in_app"
