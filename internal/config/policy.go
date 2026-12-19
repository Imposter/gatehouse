package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
)

// MFA is the realm's second-factor policy (mfa).
type MFA struct {
	// Second factor required for: An access rule naming the users who must have a second
	// factor; one without is asked to set one up after signing in. Empty means nobody.
	//
	// A second factor is an authenticator app, a passkey, or a phone number when sms is a
	// second factor.
	RequiredFor *Access `yaml:"required_for" docs:"configuration.md#mfa-policy-and-terms"`
}

// Terms are the realm's terms of service (terms). With required, everyone accepts the
// current version once, at their next sign-in, before returning to the app; a new version
// asks again. Acceptance is kept per user (version and time) and audited.
type Terms struct {
	// Terms version: The name of the current terms; changing it asks everyone to accept
	// again. Letters, digits and . _ - (up to 64). Needed when any terms setting is set.
	Version string `yaml:"version" example:"2026-01" docs:"configuration.md#mfa-policy-and-terms"`
	// Terms URL: Where the terms are published; the acceptance page links to it. An http(s)
	// URL, needed when any terms setting is set.
	URL string `yaml:"url" example:"https://example.com/terms"`
	// Require acceptance: Asks everyone to accept the current version once, at their next
	// sign-in, before returning to the app.
	Required bool `yaml:"required"`
}

// Required actions: what a user may be asked to do after signing in, before returning to
// the app. Some are set on a user (by an admin), some follow from policy (mfa, terms,
// required attributes).
const (
	ActionVerifyEmail    = "verify_email"
	ActionUpdatePassword = "update_password"
	ActionConfigureTOTP  = "configure_totp"
	ActionConfigureMFA   = "configure_mfa"
	ActionAcceptTerms    = "accept_terms"
	ActionUpdateProfile  = "update_profile"
)

// RequiredActions lists every action, in the order they are asked for.
var RequiredActions = []string{ActionVerifyEmail, ActionUpdatePassword, ActionConfigureTOTP, ActionConfigureMFA, ActionUpdateProfile, ActionAcceptTerms}

// TermsRequired reports whether users must accept the current terms.
func (c *Config) TermsRequired() bool { return c.Terms.Required && c.Terms.Version != "" }

var termsVersionRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (c *Config) finishPolicy() error {
	if c.MFA.RequiredFor != nil {
		if err := c.MFA.RequiredFor.normalize(); err != nil {
			return fmt.Errorf("mfa.required_for: %w", err)
		}
	}
	t := &c.Terms
	if t.Version == "" && t.URL == "" && !t.Required {
		return nil
	}
	if !termsVersionRe.MatchString(t.Version) {
		return errors.New("terms.version is required: letters, digits, '.', '_' and '-', like 2026-01")
	}
	u, err := url.Parse(t.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("terms.url must be an http(s) URL")
	}
	return nil
}
