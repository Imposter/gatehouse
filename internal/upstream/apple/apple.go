// Package apple is Sign in with Apple: OpenID Connect with differences of its own.
//
//   - The client secret is a JWT signed with the team's key (ES256). One is signed for each
//     request, valid for secretTTL.
//   - With any scope, Apple answers only with response_mode=form_post.
//   - The name comes beside the answer, not in the ID token, and only the first time.
//   - PKCE, prompt and max_age aren't among Apple's documented parameters, so none is sent.
//     The nonce in the ID token ties the code to the sign-in, which is what PKCE would do, and
//     the code is worthless without the signed client secret.
//   - Apple expects an app to revoke its tokens when it deletes an account.
//
// The endpoints are the ones Apple documents.
package apple

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	goidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream"
	"github.com/Imposter/gatehouse/internal/upstream/oidc"
)

const (
	// Issuer is Apple's address: the issuer of its ID tokens, and where its endpoints are.
	Issuer        = "https://appleid.apple.com"
	authorizePath = "/auth/authorize"
	tokenPath     = "/auth/token"
	keysPath      = "/auth/keys"
	revokePath    = "/auth/revoke"

	// secretTTL is how long a client secret is valid (Apple allows six months).
	secretTTL = 5 * time.Minute
	// maxName is the longest name taken from Apple's answer, like the account page's.
	maxName = 128
	// maxErrorBody bounds what is read of an error response.
	maxErrorBody = 4 << 10
)

// Provider is Sign in with Apple. It implements upstream.Provider, FormPoster and Revoker.
type Provider struct {
	cfg  *config.Upstream
	url  string
	oidc oidc.Provider // without a client secret, which is signed for each request
}

// New is the provider for an upstream of type apple. address replaces Issuer, for tests.
func New(uc *config.Upstream, redirectURL string, client *http.Client, address string) *Provider {
	if address == "" {
		address = Issuer
	}
	hc := *client
	// None of Apple's endpoints redirects, and the code, the secret and the tokens must not
	// follow one.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	keySet := goidc.NewRemoteKeySet(goidc.ClientContext(context.Background(), &hc), address+keysPath)
	return &Provider{cfg: uc, url: address, oidc: oidc.Provider{
		OAuth: oauth2.Config{
			ClientID:    uc.ClientID,
			Endpoint:    oauth2.Endpoint{AuthURL: address + authorizePath, TokenURL: address + tokenPath, AuthStyle: oauth2.AuthStyleInParams},
			RedirectURL: redirectURL,
			Scopes:      uc.Scopes,
		},
		Verifier: goidc.NewVerifier(address, keySet, &goidc.Config{ClientID: uc.ClientID, SupportedSigningAlgs: []string{goidc.RS256, goidc.ES256}}),
		HTTP:     &hc,
		NoPKCE:   true,
	}}
}

// LoginURL implements upstream.Provider.
func (p *Provider) LoginURL(r upstream.Request) string {
	u := p.oidc.OAuth.AuthCodeURL(r.State, goidc.Nonce(r.Nonce), oauth2.SetAuthURLParam("response_mode", "form_post"))
	return strings.ReplaceAll(u, "+", "%20") // Apple asks for %20 between scopes (a literal + is %2B)
}

// ReadPost implements upstream.FormPoster.
func (p *Provider) ReadPost(form url.Values) upstream.Answer {
	return upstream.Answer{Code: form.Get("code"), Error: form.Get("error"), Name: displayName(form.Get("user"))}
}

// Identify implements upstream.Provider.
func (p *Provider) Identify(ctx context.Context, a upstream.Answer, r upstream.Request) (*upstream.Identity, error) {
	secret, err := p.clientSecret()
	if err != nil {
		return nil, &upstream.Refusal{Reason: "the client secret can't be signed", Err: err}
	}
	op := p.oidc
	op.OAuth.ClientSecret = secret
	id, tok, err := op.Redeem(ctx, a, r)
	if err != nil {
		return nil, err
	}
	id.Name, id.NameOnce = a.Name, true
	id.Claims = booleans(id.Claims)
	id.RefreshToken = tok.RefreshToken
	return id, nil
}

func (p *Provider) clientSecret() (string, error) {
	return signSecret(p.cfg.Apple.Key(), p.cfg.Apple.KeyID, p.cfg.Apple.TeamID, p.cfg.ClientID, p.url, time.Now())
}

func signSecret(key *ecdsa.PrivateKey, keyID, teamID, clientID, audience string, now time.Time) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: keyID}}, nil)
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: teamID, Subject: clientID, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(secretTTL)),
	}).Serialize()
}

// user is the JSON Apple posts as "user", at a person's first sign-in only.
type user struct {
	Name struct {
		First string `json:"firstName"`
		Last  string `json:"lastName"`
	} `json:"name"`
}

// displayName is the name in Apple's "user" field, or "". The field comes through the browser,
// unsigned, so whoever signs in can make it say anything: it is only ever a display name, as
// one typed on the account page, and the email in it is ignored (the ID token has it).
func displayName(raw string) string {
	var u user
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
	if len(name) > maxName {
		return ""
	}
	return name
}

// booleans writes the claims Apple sends as a string or a boolean as booleans, so that
// what claim mappers read doesn't depend on which it was.
func booleans(raw json.RawMessage) json.RawMessage {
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

// tokenError is an error response (RFC 6749 section 5.2).
type tokenError struct {
	Error string `json:"error"`
}

// Revoke implements upstream.Revoker.
func (p *Provider) Revoke(ctx context.Context, refreshToken string) (permanent bool, err error) {
	secret, err := p.clientSecret()
	if err != nil {
		return false, err
	}
	form := url.Values{"client_id": {p.cfg.ClientID}, "client_secret": {secret}, "token": {refreshToken}, "token_type_hint": {"refresh_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url+revokePath, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Gatehouse")
	res, err := p.oidc.HTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK { // also for a token that was invalid already
		return false, nil
	}
	var out tokenError
	json.NewDecoder(io.LimitReader(res.Body, maxErrorBody)).Decode(&out)
	// A refused client is the configuration's fault, which can be put right meanwhile.
	return res.StatusCode == http.StatusBadRequest && out.Error != "invalid_client", fmt.Errorf("status %d %.64q", res.StatusCode, out.Error)
}
