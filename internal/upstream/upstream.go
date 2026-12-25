// Package upstream is what Gatehouse needs from an external identity provider people sign in
// with over OAuth: where to send the browser, and who came back. Each kind of provider is a
// package of its own below this one, and package providers picks the one a configuration
// asks for. The rest (the browser's cookies, sessions, accounts) is the server's, the same
// for every provider.
//
// To add a provider: if it speaks plain OpenID Connect or OAuth 2.0, a preset in
// internal/config is enough. If it differs, give it a package that implements Provider (and
// FormPoster or Revoker where they apply) and a case in package providers.
//
// SAML identity providers aren't here: they share none of this protocol (see the server's
// saml_sp.go).
package upstream

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

// Provider signs people in at one configured upstream.
type Provider interface {
	// LoginURL is where the browser goes to sign in.
	LoginURL(Request) string
	// Identify redeems the provider's answer to a request and says who signed in, having
	// checked everything the provider's protocol allows. Its error is a *Refusal.
	Identify(context.Context, Answer, Request) (*Identity, error)
}

// FormPoster is a Provider that answers with a cross-site POST to the callback
// (response_mode=form_post) instead of a redirect.
type FormPoster interface {
	// ReadPost reads the posted answer. Nothing in it is verified yet.
	ReadPost(url.Values) Answer
}

// Revoker is a Provider that wants to be told when an account is gone: Identity.RefreshToken
// is kept until then, and revoked.
type Revoker interface {
	// Revoke revokes a refresh token; one that is invalid already is no error. permanent
	// says that trying again won't help.
	Revoke(ctx context.Context, refreshToken string) (permanent bool, err error)
}

// Ask is what a sign-in asks of the person at the provider.
type Ask int

const (
	AskNothing Ask = iota
	// AskAccount: let them choose an account.
	AskAccount
	// AskFresh: sign in again, whatever session the provider has.
	AskFresh
	// AskFreshTime: AskFresh, and have the provider say when they signed in
	// (Identity.AuthTime).
	AskFreshTime
)

// Request is one sign-in at a provider. A provider that has no use for a value ignores it.
type Request struct {
	State, Nonce string
	// Verifier is the PKCE code verifier.
	Verifier string
	Ask      Ask
}

// Answer is what the provider sent the browser back with.
type Answer struct {
	Code, Error string
	// Name is the display name, from a provider that gives it here. It came through the
	// browser, unsigned.
	Name string
}

// Identity is who signed in.
type Identity struct {
	// Subject is the provider's stable ID for the account.
	Subject       string
	Email         string
	EmailVerified bool
	Name, Picture string
	// NameOnce: the provider gives the name at the first sign-in only, so none means
	// unchanged.
	NameOnce bool
	// AuthTime is when the provider signed the person in; zero when it doesn't say.
	AuthTime time.Time
	// Claims is everything the provider said, a JSON object.
	Claims json.RawMessage
	// RefreshToken is set by a Revoker.
	RefreshToken string
	// Warning is something that went wrong without stopping the sign-in, for the log.
	Warning error
}

// Refusal is a sign-in that failed at the provider. Reason says which step in a few words,
// with nothing from the provider in it.
type Refusal struct {
	Reason string
	Err    error
}

func (r *Refusal) Error() string { return r.Reason + ": " + r.Err.Error() }
func (r *Refusal) Unwrap() error { return r.Err }

// Truth reads a true/false value that some providers send as a string. Anything but true is
// false.
func Truth(v any) bool {
	switch v := v.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	}
	return false
}
