// Package google signs people in with their Google account. Google is an OpenID Connect
// provider that supports only part of what the specification lets a client ask for.
package google

import (
	"context"
	"net/http"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream/oidc"
)

// New is the provider for a Google upstream.
//
// Google documents the prompt values none, consent and select_account, and not login, so a
// fresh sign-in is asked for with the account chooser: the person has to act, though Google may
// not ask for their password. It documents no max_age, and sends auth_time only to clients set
// up for it, so a sign-in at Google never counts as proven fresh (it confirms no email link).
func New(ctx context.Context, uc *config.Upstream, redirectURL string, hc *http.Client) (*oidc.Provider, error) {
	p, err := oidc.New(ctx, uc, redirectURL, hc)
	if err != nil {
		return nil, err
	}
	p.FreshPrompt, p.NoMaxAge = oidc.PromptSelectAccount, true
	return p, nil
}
