package server

import (
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/Imposter/gatehouse/internal/upstream"
)

// Providers that answer with a cross-site POST (upstream.FormPoster; Sign in with Apple).
//
// The browser cookie is SameSite=Lax, so it doesn't come with that request, and there is no
// telling then whether this is the browser that started the sign-in. The ways out were:
//
//   - SameSite=None on the browser cookie: every cross-site request to Gatehouse would carry
//     it, for every sign-in, to serve one provider.
//   - A second, SameSite=None cookie for these sign-ins only: contained, but one more
//     credential open to cross-site requests, and browsers keep restricting such cookies.
//   - A page that posts the answer again from Gatehouse's own origin: needs a script, and puts
//     the code in a document.
//   - Not to act on it yet. This one: as for SAML responses, which arrive the same way.
//
// So nothing happens at the POST but to keep the answer, for a sign-in whose state it names,
// and to send the browser on to a URL of Gatehouse's with a random one-time token. That is a
// top-level GET, which carries Lax cookies, and there (handleUpstreamContinue) the browser must
// be the one that started before the code is redeemed. A forged POST, or someone else's answer
// posted from a victim's browser, gets no further than that check.

const challengeUpstreamPost = "upstream_post"

// postedAnswer is a provider's answer, waiting for the browser to come back with its cookies.
type postedAnswer struct {
	Interaction string `json:"interaction"` // the interaction's ID hash
	Answer      []byte `json:"answer"`      // an upstream.Answer, sealed: it has the code
}

func postedAnswerContext(ixHash string) string { return "upstream-answer:" + ixHash }

// handleUpstreamPost receives a provider's answer in a cross-site POST.
func (s *Server) handleUpstreamPost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("upstream")
	uc := s.cfg().Upstream(id)
	if uc == nil || uc.IsSAML() {
		http.NotFound(w, r)
		return
	}
	p, err := s.upstream(r.Context(), id)
	if err != nil {
		s.refuseSignIn(w, r, "upstream_unavailable", "", "upstream "+id+" is unavailable: "+err.Error())
		return
	}
	poster, ok := p.(upstream.FormPoster)
	if !ok {
		http.NotFound(w, r)
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		s.refuseSignIn(w, r, "login_failed", "", "the answer from upstream "+id+" can't be read")
		return
	}
	once := url.Values{} // a repeated parameter counts as none
	for k := range form {
		if v, ok := single(form, k); ok {
			once.Set(k, v)
		}
	}
	ix, ok := s.upstreamInteraction(w, r, once.Get("state"))
	if !ok {
		return
	}
	answer, err := json.Marshal(poster.ReadPost(once))
	if err != nil {
		s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "keeping the upstream's answer failed")
		return
	}
	s.continueLater(w, r, challengeUpstreamPost, "/callback/"+id+"/continue",
		postedAnswer{Interaction: ix.IDHash, Answer: s.box.Seal(answer, postedAnswerContext(ix.IDHash))})
}

// handleUpstreamContinue finishes the sign-in in the browser that started it.
func (s *Server) handleUpstreamContinue(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("upstream")
	var in postedAnswer
	if !s.takeContinued(r, challengeUpstreamPost, &in) {
		s.refuseSignIn(w, r, "expired", "", "no answer from the upstream is waiting (expired, or used already)")
		return
	}
	ix, err := s.store.PendingInteractionByHash(r.Context(), in.Interaction)
	if err != nil || ix.UpstreamID != id {
		s.refuseSignIn(w, r, "expired", "", "the upstream's answer matches no sign-in in progress (expired or finished)")
		return
	}
	var answer upstream.Answer
	raw, err := s.box.Open(in.Answer, postedAnswerContext(ix.IDHash))
	if err == nil {
		err = json.Unmarshal(raw, &answer)
	}
	if err != nil {
		s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "the kept answer can't be opened")
		return
	}
	p, err := s.upstream(r.Context(), id)
	if err != nil {
		s.refuseSignIn(w, r, "upstream_unavailable", ix.Params.ClientID, "upstream "+id+" is unavailable: "+err.Error())
		return
	}
	s.upstreamAnswered(w, r, ix, p, answer)
}
