package server

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// Sign in with Apple (upstreams of type apple): OpenID Connect with differences of its own.
//
//   - The client secret is a JWT signed with the team's key (ES256). Gatehouse signs one for
//     each request, valid for appleSecretTTL.
//   - With any scope, Apple answers only with response_mode=form_post: a cross-site POST to
//     the callback, which carries no SameSite=Lax cookie. See handleAppleCallback.
//   - The name comes beside the answer, not in the ID token, and only the first time.
//   - PKCE, prompt and max_age aren't among Apple's documented parameters, so none is sent.
//     The nonce in the ID token ties the code to this sign-in, which is what PKCE would do,
//     and the code is worthless without the signed client secret.
//   - Apple expects an app to revoke its tokens when it deletes an account (revokeRound).
//
// The endpoints are the ones Apple documents, under appleIssuer.

const (
	appleIssuer        = "https://appleid.apple.com"
	appleAuthorizePath = "/auth/authorize"
	appleTokenPath     = "/auth/token"
	appleKeysPath      = "/auth/keys"
	appleRevokePath    = "/auth/revoke"

	// appleSecretTTL is how long a client secret is valid (Apple allows six months).
	appleSecretTTL = 5 * time.Minute
	// appleMaxName is the longest name taken from Apple's answer, like the account page's.
	appleMaxName = 128

	challengeApple = "apple_callback"
)

// appleUpstream is the client for a Sign in with Apple upstream.
func (s *Server) appleUpstream(uc *config.Upstream) *upstreamClient {
	hc := *s.upHTTP
	// None of Apple's endpoints redirects, and the code, the secret and the tokens must not
	// follow one.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// The key set outlives this request, so it isn't tied to its context.
	keySet := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), &hc), s.appleURL+appleKeysPath)
	return &upstreamClient{
		cfg: uc,
		oauth: &oauth2.Config{
			ClientID:    uc.ClientID, // the secret is signed for each exchange
			Endpoint:    oauth2.Endpoint{AuthURL: s.appleURL + appleAuthorizePath, TokenURL: s.appleURL + appleTokenPath, AuthStyle: oauth2.AuthStyleInParams},
			RedirectURL: s.cfg().URL("/callback/" + uc.ID),
			Scopes:      uc.Scopes,
		},
		verifier: oidc.NewVerifier(s.appleURL, keySet, &oidc.Config{ClientID: uc.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256}}),
		http:     &hc,
	}
}

// appleClientSecret signs a client secret.
func (s *Server) appleClientSecret(uc *config.Upstream) (string, error) {
	return signAppleSecret(uc.Apple.Key(), uc.Apple.KeyID, uc.Apple.TeamID, uc.ClientID, s.appleURL, time.Now())
}

func signAppleSecret(key *ecdsa.PrivateKey, keyID, teamID, clientID, audience string, now time.Time) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: keyID}}, nil)
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: teamID, Subject: clientID, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(appleSecretTTL)),
	}).Serialize()
}

// appleLoginURL is where the browser goes to sign in at Apple.
func appleLoginURL(up *upstreamClient, state, nonce string) string {
	u := up.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.SetAuthURLParam("response_mode", "form_post"))
	return strings.ReplaceAll(u, "+", "%20") // Apple asks for %20 between scopes (a literal + is %2B)
}

// appleAnswer is Apple's answer, waiting for the browser to come back with its cookies.
type appleAnswer struct {
	Interaction string `json:"interaction"` // the interaction's ID hash
	Code        []byte `json:"code"`        // sealed
	Error       string `json:"error,omitempty"`
	Name        string `json:"name,omitempty"`
}

func appleCodeContext(ixHash string) string { return "apple-code:" + ixHash }

// handleAppleCallback receives Apple's answer, a cross-site POST.
//
// The browser cookie is SameSite=Lax, so it doesn't come with this request, and there is no
// telling here whether this is the browser that started the sign-in. The ways out were:
//
//   - SameSite=None on the browser cookie: every cross-site request to Gatehouse would carry
//     it, for every sign-in, to serve one provider.
//   - A second, SameSite=None cookie for sign-ins with Apple only: contained, but one more
//     credential open to cross-site requests, and browsers keep restricting such cookies.
//   - A page that posts the answer again from Gatehouse's own origin: needs a script, and
//     puts the code in a document.
//   - Not to act on it yet. This one: as for SAML responses, which arrive the same way.
//
// So nothing happens here but to keep the answer, for a sign-in whose state it names, and to
// send the browser on to a URL of Gatehouse's with a random one-time token. That is a
// top-level GET, which carries Lax cookies, and there (handleAppleContinue) the browser must
// be the one that started before the code is redeemed. A forged POST, or someone else's
// answer posted from a victim's browser, gets no further than that check.
func (s *Server) handleAppleCallback(w http.ResponseWriter, r *http.Request) {
	uc := s.cfg().Upstream(r.PathValue("upstream"))
	if uc == nil || !uc.IsApple() {
		http.NotFound(w, r)
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		s.refuseSignIn(w, r, "login_failed", "", "the answer from upstream "+uc.ID+" can't be read")
		return
	}
	get := func(k string) string {
		v, _ := single(form, k) // a repeated parameter counts as none
		return v
	}
	ix, err := s.store.InteractionByUpstreamState(r.Context(), get("state"))
	if err != nil || ix.UpstreamID != uc.ID {
		s.refuseSignIn(w, r, "expired", "", "the upstream's answer matches no sign-in in progress (expired, finished, or an unknown state)")
		return
	}
	s.continueLater(w, r, challengeApple, "/callback/"+uc.ID+"/continue", appleAnswer{
		Interaction: ix.IDHash, Code: s.box.seal([]byte(get("code")), appleCodeContext(ix.IDHash)),
		Error: truncate(get("error"), 64), Name: appleName(get("user")),
	})
}

// handleAppleContinue finishes the sign-in in the browser that started it.
func (s *Server) handleAppleContinue(w http.ResponseWriter, r *http.Request) {
	var in appleAnswer
	uc := s.cfg().Upstream(r.PathValue("upstream"))
	if uc == nil || !uc.IsApple() || !s.takeContinued(r, challengeApple, &in) {
		s.refuseSignIn(w, r, "expired", "", "no answer from the upstream is waiting (expired, or used already)")
		return
	}
	ix, err := s.store.PendingInteractionByHash(r.Context(), in.Interaction)
	if err != nil || ix.UpstreamID != uc.ID {
		s.refuseSignIn(w, r, "expired", "", "the upstream's answer matches no sign-in in progress (expired or finished)")
		return
	}
	code, err := s.box.open(in.Code, appleCodeContext(ix.IDHash))
	if err != nil {
		s.refuseSignIn(w, r, "server_error", ix.Params.ClientID, "the kept answer can't be opened")
		return
	}
	s.upstreamAnswered(w, r, ix, upstreamAnswer{code: string(code), err: in.Error, name: in.Name})
}

// appleUser is the JSON Apple posts as "user", at a person's first sign-in only.
type appleUser struct {
	Name struct {
		First string `json:"firstName"`
		Last  string `json:"lastName"`
	} `json:"name"`
}

// appleName is the name in Apple's "user" field, or "". The field comes through the browser,
// unsigned, so whoever signs in can make it say anything: it is only ever a display name, as
// one typed on the account page, and the email in it is ignored (the ID token has it).
func appleName(raw string) string {
	var u appleUser
	if json.Unmarshal([]byte(raw), &u) != nil {
		return ""
	}
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, u.Name.First+" "+u.Name.Last)
	name := strings.Join(strings.Fields(clean), " ")
	if len(name) > appleMaxName {
		return ""
	}
	return name
}

// appleClaims writes the claims Apple sends as a string or a boolean as booleans, so that
// what claim mappers read doesn't depend on which it was.
func appleClaims(raw json.RawMessage) json.RawMessage {
	var claims map[string]json.RawMessage
	if json.Unmarshal(raw, &claims) != nil {
		return raw
	}
	for _, k := range []string{"email_verified", "is_private_email"} {
		switch string(claims[k]) {
		case `"true"`:
			claims[k] = json.RawMessage("true")
		case `"false"`:
			claims[k] = json.RawMessage("false")
		}
	}
	out, err := json.Marshal(claims)
	if err != nil {
		return raw
	}
	return out
}

// ---- revoking tokens -----------------------------------------------------------------------

const (
	revokeLease   = time.Minute // well over a request's own timeout
	revokeTimeout = 10 * time.Second
	revokeBatch   = 8
	revokePoll    = 10 * time.Second
	// The pause after a failed attempt: revokeRetryMin, doubling, at most revokeRetryMax.
	revokeRetryMin = 30 * time.Second
	revokeRetryMax = time.Hour
	maxErrorBody   = 4 << 10
)

func upstreamTokenContext(upstreamID string) string { return "upstream-token:" + upstreamID }

// runRevocations revokes the provider tokens of deleted accounts (store/revocations.go)
// until ctx is done.
func (s *Server) runRevocations(ctx context.Context) {
	for {
		n, err := s.revokeRound(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.dbWarn("revocation queue not read", err)
		}
		if n > 0 && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(revokePoll):
		}
	}
}

func (s *Server) revokeRound(ctx context.Context) (int, error) {
	batch, err := s.store.ClaimRevocations(ctx, revokeLease, revokeBatch)
	var wg sync.WaitGroup
	for _, x := range batch {
		// Not ctx: a request under way is finished, and its row settled, even at shutdown.
		wg.Go(func() { s.revokeUpstreamToken(context.WithoutCancel(ctx), x) })
	}
	wg.Wait()
	return len(batch), err
}

func (s *Server) revokeUpstreamToken(ctx context.Context, x *store.UpstreamRevocation) {
	done := func(event string, detail map[string]any) {
		detail["upstream"], detail["attempts"] = x.Upstream, x.Attempts
		s.store.Audit(ctx, &store.AuditEvent{Event: event, Detail: detail})
		if err := s.store.FinishRevocation(ctx, x); err != nil {
			s.dbWarn("revocation not removed from the queue", err)
		}
	}
	giveUp := func(reason string) {
		s.log.Warn("upstream token not revoked", "upstream", x.Upstream, "reason", reason, "attempts", x.Attempts)
		done("upstream_token_revoke_failed", map[string]any{"reason": reason})
	}
	uc := s.cfg().Upstream(x.Upstream)
	if uc == nil || !uc.IsApple() {
		giveUp("the upstream is no longer configured")
		return
	}
	if time.Now().Unix() >= x.ExpiresAt {
		giveUp("expired")
		return
	}
	token, err := s.box.open(x.Token, upstreamTokenContext(x.Upstream))
	if err != nil {
		giveUp("the kept token can't be opened (another secret_key_file?)")
		return
	}
	permanent, err := s.appleRevoke(ctx, uc, string(token))
	switch {
	case err == nil:
		done("upstream_token_revoked", map[string]any{})
	case permanent:
		giveUp(err.Error())
	default:
		s.log.Warn("upstream token not revoked yet", "upstream", x.Upstream, "attempts", x.Attempts, "err", err)
		if err := s.store.RetryRevocation(ctx, x, revokeRetryDelay(x.Attempts)); err != nil {
			s.dbWarn("revocation not released", err)
		}
	}
}

func revokeRetryDelay(attempts int) time.Duration {
	d := revokeRetryMin
	for i := 1; i < attempts && d < revokeRetryMax; i++ {
		d *= 2
	}
	return min(d, revokeRetryMax)
}

// appleRevoke revokes a refresh token at Apple. permanent: trying again won't help.
func (s *Server) appleRevoke(ctx context.Context, uc *config.Upstream, token string) (permanent bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	up, err := s.upstream(ctx, uc.ID)
	if err != nil {
		return false, err
	}
	secret, err := s.appleClientSecret(uc)
	if err != nil {
		return false, err
	}
	form := url.Values{"client_id": {uc.ClientID}, "client_secret": {secret}, "token": {token}, "token_type_hint": {"refresh_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.appleURL+appleRevokePath, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Gatehouse")
	res, err := up.http.Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK { // also for a token that was invalid already
		return false, nil
	}
	var out oauthError
	json.NewDecoder(io.LimitReader(res.Body, maxErrorBody)).Decode(&out)
	err = fmt.Errorf("status %d %s", res.StatusCode, truncate(out.Error, 64))
	// A refused client is the configuration's fault, which can be put right meanwhile.
	return res.StatusCode == http.StatusBadRequest && out.Error != "invalid_client", err
}
