// Package providers picks the implementation for a configured upstream.
package providers

import (
	"context"
	"fmt"
	"net/http"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream"
	"github.com/Imposter/gatehouse/internal/upstream/apple"
	"github.com/Imposter/gatehouse/internal/upstream/google"
	"github.com/Imposter/gatehouse/internal/upstream/oauth2"
	"github.com/Imposter/gatehouse/internal/upstream/oidc"
)

// Options are what every provider is made with.
type Options struct {
	// RedirectURL is the upstream's callback.
	RedirectURL string
	HTTP        *http.Client
	// AppleURL replaces Apple's address (for tests).
	AppleURL string
}

// New makes the provider for uc. An OpenID Connect issuer is discovered, so it can fail while
// the issuer can't be reached.
func New(ctx context.Context, uc *config.Upstream, o Options) (upstream.Provider, error) {
	switch {
	case uc.IsApple():
		return apple.New(uc, o.RedirectURL, o.HTTP, o.AppleURL), nil
	case uc.IsOAuth2():
		return oauth2.New(uc, o.RedirectURL, o.HTTP), nil
	case uc.IsGoogle():
		return google.New(ctx, uc, o.RedirectURL, o.HTTP)
	case uc.Type == config.UpstreamOIDC:
		return oidc.New(ctx, uc, o.RedirectURL, o.HTTP)
	}
	return nil, fmt.Errorf("an upstream of type %s has no OAuth provider", uc.Type)
}
