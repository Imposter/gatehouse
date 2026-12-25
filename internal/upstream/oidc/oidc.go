// Package oidc signs people in at an OpenID Connect provider: the authorization code flow
// with PKCE and a nonce, and an ID token that says who it was.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream"
)

// Values of the prompt parameter.
const (
	PromptLogin         = "login"
	PromptSelectAccount = "select_account"
)

// Provider is an OpenID Connect provider. Packages for providers that differ build on it.
type Provider struct {
	OAuth    oauth2.Config
	Verifier *oidc.IDTokenVerifier
	HTTP     *http.Client
	// NoPKCE: the provider doesn't support PKCE.
	NoPKCE bool
	// FreshPrompt is the prompt that asks for a fresh sign-in.
	FreshPrompt string
	// NoMaxAge: the provider doesn't support max_age, so it never says when it signed the
	// person in.
	NoMaxAge bool
}

// New discovers the upstream's issuer.
func New(ctx context.Context, uc *config.Upstream, redirectURL string, hc *http.Client) (*Provider, error) {
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, hc), uc.Issuer)
	if err != nil {
		return nil, err
	}
	return &Provider{
		OAuth:       oauth2.Config{ClientID: uc.ClientID, ClientSecret: uc.ClientSecret, Endpoint: p.Endpoint(), RedirectURL: redirectURL, Scopes: uc.Scopes},
		Verifier:    p.Verifier(&oidc.Config{ClientID: uc.ClientID}),
		HTTP:        hc,
		FreshPrompt: PromptLogin,
	}, nil
}

// LoginURL implements upstream.Provider.
func (p *Provider) LoginURL(r upstream.Request) string {
	opts := []oauth2.AuthCodeOption{oidc.Nonce(r.Nonce)}
	if !p.NoPKCE {
		opts = append(opts, oauth2.S256ChallengeOption(r.Verifier))
	}
	switch r.Ask {
	case upstream.AskAccount:
		opts = append(opts, oauth2.SetAuthURLParam("prompt", PromptSelectAccount))
	case upstream.AskFresh, upstream.AskFreshTime:
		opts = append(opts, oauth2.SetAuthURLParam("prompt", p.FreshPrompt))
		if r.Ask == upstream.AskFreshTime && !p.NoMaxAge {
			// max_age makes the provider say when it signed the person in (auth_time).
			opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"))
		}
	}
	return p.OAuth.AuthCodeURL(r.State, opts...)
}

// Identify implements upstream.Provider.
func (p *Provider) Identify(ctx context.Context, a upstream.Answer, r upstream.Request) (*upstream.Identity, error) {
	id, _, err := p.Redeem(ctx, a, r)
	return id, err
}

// claims are the ID token's claims Gatehouse reads.
type claims struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified any    `json:"email_verified"` // a boolean, or "true" from some providers
	Name          string `json:"name"`
	Picture       string `json:"picture"`
	AuthTime      int64  `json:"auth_time"`
}

// Redeem is Identify, and also returns the token response.
func (p *Provider) Redeem(ctx context.Context, a upstream.Answer, r upstream.Request) (*upstream.Identity, *oauth2.Token, error) {
	ctx = oidc.ClientContext(ctx, p.HTTP)
	var opts []oauth2.AuthCodeOption
	if !p.NoPKCE {
		opts = append(opts, oauth2.VerifierOption(r.Verifier))
	}
	tok, err := p.OAuth.Exchange(ctx, a.Code, opts...)
	if err != nil {
		return nil, nil, &upstream.Refusal{Reason: "the code exchange failed", Err: err}
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier.Verify(ctx, raw)
	if err == nil && (r.Nonce == "" || idt.Nonce != r.Nonce) {
		err = errors.New("the nonce is another sign-in's")
	}
	if err != nil {
		return nil, nil, &upstream.Refusal{Reason: "the ID token was rejected (signature, issuer, audience, expiry or nonce)", Err: err}
	}
	var c claims
	var all json.RawMessage
	if err = idt.Claims(&c); err == nil {
		err = idt.Claims(&all)
	}
	if err == nil && c.Subject == "" {
		err = errors.New("no sub")
	}
	if err != nil {
		return nil, nil, &upstream.Refusal{Reason: "the ID token has no usable subject", Err: err}
	}
	id := &upstream.Identity{Subject: c.Subject, Email: c.Email, EmailVerified: upstream.Truth(c.EmailVerified), Name: c.Name, Picture: c.Picture, Claims: all}
	if c.AuthTime > 0 {
		id.AuthTime = time.Unix(c.AuthTime, 0)
	}
	return id, tok, nil
}
