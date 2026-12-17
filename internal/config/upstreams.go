package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Upstream is an external identity provider users sign in with: an OpenID Connect issuer
// (type oidc, the default), or a plain OAuth 2.0 provider with a user info API (type
// oauth2), such as GitHub. A preset fills in a well-known provider's settings.
type Upstream struct {
	ID               string   `yaml:"id"`
	Name             string   `yaml:"name"`
	Type             string   `yaml:"type"`   // oidc (default) | oauth2 | saml
	Preset           string   `yaml:"preset"` // github | gitlab | discord | facebook | x
	Issuer           string   `yaml:"issuer"` // oidc
	ClientID         string   `yaml:"client_id"`
	ClientSecret     string   `yaml:"client_secret"`
	ClientSecretFile string   `yaml:"client_secret_file"`
	Scopes           []string `yaml:"scopes"`

	// The rest is for type oauth2, which has no discovery and no ID token: Gatehouse
	// reads who signed in from the user info endpoint, with the access token.
	AuthorizationEndpoint string `yaml:"authorization_endpoint"`
	TokenEndpoint         string `yaml:"token_endpoint"`
	UserinfoEndpoint      string `yaml:"userinfo_endpoint"`
	// EmailsEndpoint lists the user's addresses the way GitHub's /user/emails does (a JSON
	// array of {email, primary, verified}). When set, the email comes only from it: the
	// primary address, and only if it is verified.
	EmailsEndpoint string `yaml:"emails_endpoint"`
	// TokenEndpointAuthMethod: client_secret_basic (default), client_secret_post, or none
	// (a public client: PKCE only, no secret).
	TokenEndpointAuthMethod string `yaml:"token_endpoint_auth_method"`
	PKCE                    *bool  `yaml:"pkce"` // default true (S256)
	// Claims says which user info fields hold the profile.
	Claims UpstreamClaims `yaml:"claims"`
	// TrustEmail counts the mapped email as verified when the provider has no field that
	// says so (claims.email_verified unset). Only for providers that only return addresses
	// they have confirmed: an unverified address taken as verified lets whoever controls it
	// at the provider claim it here.
	TrustEmail bool `yaml:"trust_email"`
	// SAML holds the settings of type saml: an external SAML 2.0 identity provider.
	SAML *UpstreamSAML `yaml:"saml"`
}

// UpstreamClaims maps user info fields to the profile, for type oauth2. Each is a field name,
// or a dotted path into nested objects ("data.id", "picture.data.url").
type UpstreamClaims struct {
	// Subject is the provider's stable, never reassigned ID for the account (a number or an
	// opaque string): never an email or a username, which can change hands.
	Subject           string `yaml:"sub"`
	Email             string `yaml:"email"`
	EmailVerified     string `yaml:"email_verified"` // a boolean (or "true") field
	Name              string `yaml:"name"`
	Picture           string `yaml:"picture"`
	PreferredUsername string `yaml:"preferred_username"` // also the name when name is empty
}

const (
	UpstreamOIDC   = "oidc"
	UpstreamOAuth2 = "oauth2"
)

// IsOAuth2 reports whether the upstream is a plain OAuth 2.0 provider (no ID token).
func (u *Upstream) IsOAuth2() bool { return u.Type == UpstreamOAuth2 }

// UsePKCE reports whether to send a PKCE (S256) challenge. Always for OIDC upstreams.
func (u *Upstream) UsePKCE() bool { return u.PKCE == nil || *u.PKCE }

// upstreamPresets are well-known providers. A preset's values apply where the
// configuration leaves a setting empty, so any of them can be overridden (a GitHub
// Enterprise server's endpoints, a self-hosted GitLab issuer).
var upstreamPresets = map[string]Upstream{
	// GitHub OAuth apps: the numeric user id is the subject; the email comes from
	// /user/emails (primary and verified), not the profile's public, unverified one.
	"github": {
		Name: "GitHub", Type: UpstreamOAuth2,
		AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
		TokenEndpoint:         "https://github.com/login/oauth/access_token",
		UserinfoEndpoint:      "https://api.github.com/user",
		EmailsEndpoint:        "https://api.github.com/user/emails",
		Scopes:                []string{"read:user", "user:email"},
		Claims:                UpstreamClaims{Subject: "id", Name: "name", Picture: "avatar_url", PreferredUsername: "login"},
	},
	// GitLab is an OpenID Connect provider; set issuer for a self-hosted one.
	"gitlab": {Name: "GitLab", Type: UpstreamOIDC, Issuer: "https://gitlab.com"},
	// Discord: "verified" says whether the account's email is verified. The avatar is a
	// hash that Gatehouse turns into its CDN URL.
	"discord": {
		Name: "Discord", Type: UpstreamOAuth2,
		AuthorizationEndpoint: "https://discord.com/oauth2/authorize",
		TokenEndpoint:         "https://discord.com/api/oauth2/token",
		UserinfoEndpoint:      "https://discord.com/api/users/@me",
		Scopes:                []string{"identify", "email"},
		Claims: UpstreamClaims{Subject: "id", Email: "email", EmailVerified: "verified", Name: "global_name",
			Picture: "avatar", PreferredUsername: "username"},
	},
	// Facebook Login: the Graph API doesn't say whether the email is verified, so it isn't
	// used unless trust_email is set.
	"facebook": {
		Name: "Facebook", Type: UpstreamOAuth2,
		AuthorizationEndpoint:   "https://www.facebook.com/dialog/oauth",
		TokenEndpoint:           "https://graph.facebook.com/oauth/access_token",
		UserinfoEndpoint:        "https://graph.facebook.com/me?fields=id,name,email,picture",
		TokenEndpointAuthMethod: "client_secret_post",
		Scopes:                  []string{"public_profile", "email"},
		Claims:                  UpstreamClaims{Subject: "id", Email: "email", Name: "name", Picture: "picture.data.url"},
	},
	// X (Twitter) OAuth 2.0 with PKCE. It gives no email.
	"x": {
		Name: "X", Type: UpstreamOAuth2,
		AuthorizationEndpoint: "https://x.com/i/oauth2/authorize",
		TokenEndpoint:         "https://api.x.com/2/oauth2/token",
		UserinfoEndpoint:      "https://api.x.com/2/users/me?user.fields=profile_image_url",
		Scopes:                []string{"users.read", "tweet.read"},
		Claims:                UpstreamClaims{Subject: "data.id", Name: "data.name", Picture: "data.profile_image_url", PreferredUsername: "data.username"},
	},
}

var (
	upstreamIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	claimPathRe  = regexp.MustCompile(`^[A-Za-z0-9_@$-]+(\.[A-Za-z0-9_@$-]+)*$`)
)

// finishUpstream applies the preset and defaults and checks one upstream.
func finishUpstream(up *Upstream, baseDir string) error {
	if up.ID == "" || (up.ClientID == "" && up.Type != UpstreamSAMLType) {
		return errors.New("each upstream needs id and client_id (or type: saml)")
	}
	if !upstreamIDRe.MatchString(up.ID) {
		return fmt.Errorf("upstream id %q: use lowercase letters, digits, - and _", up.ID)
	}
	if up.Preset != "" {
		p, ok := upstreamPresets[up.Preset]
		if !ok {
			return fmt.Errorf("upstream %s: unknown preset %q (github, gitlab, discord, facebook, x)", up.ID, up.Preset)
		}
		if up.Type != "" && up.Type != p.Type {
			return fmt.Errorf("upstream %s: preset %s is type %s", up.ID, up.Preset, p.Type)
		}
		applyPreset(up, &p)
	}
	def(&up.Type, UpstreamOIDC)
	if up.ClientSecretFile != "" {
		s, err := readSecretFile(baseDir, up.ClientSecretFile)
		if err != nil {
			return fmt.Errorf("upstream %s: %w", up.ID, err)
		}
		up.ClientSecret = s
	}
	def(&up.Name, up.ID)
	var err error
	switch up.Type {
	case UpstreamOIDC:
		err = up.finishOIDC()
	case UpstreamOAuth2:
		err = up.finishOAuth2()
	case UpstreamSAMLType:
		err = up.finishSAML(baseDir)
	default:
		err = fmt.Errorf("type %q: use oidc, oauth2 or saml", up.Type)
	}
	if err != nil {
		return fmt.Errorf("upstream %s: %w", up.ID, err)
	}
	return nil
}

func applyPreset(up, p *Upstream) {
	def(&up.Name, p.Name)
	def(&up.Type, p.Type)
	def(&up.Issuer, p.Issuer)
	def(&up.AuthorizationEndpoint, p.AuthorizationEndpoint)
	def(&up.TokenEndpoint, p.TokenEndpoint)
	def(&up.UserinfoEndpoint, p.UserinfoEndpoint)
	def(&up.EmailsEndpoint, p.EmailsEndpoint)
	def(&up.TokenEndpointAuthMethod, p.TokenEndpointAuthMethod)
	if len(up.Scopes) == 0 {
		up.Scopes = p.Scopes
	}
	c, pc := &up.Claims, &p.Claims
	def(&c.Subject, pc.Subject)
	def(&c.Email, pc.Email)
	def(&c.EmailVerified, pc.EmailVerified)
	def(&c.Name, pc.Name)
	def(&c.Picture, pc.Picture)
	def(&c.PreferredUsername, pc.PreferredUsername)
}

func (up *Upstream) finishOIDC() error {
	if up.SAML != nil {
		return errors.New("saml: is for type: saml")
	}
	if up.Issuer == "" {
		return errors.New("needs an issuer (or type: oauth2 with its endpoints)")
	}
	if up.AuthorizationEndpoint != "" || up.TokenEndpoint != "" || up.UserinfoEndpoint != "" || up.EmailsEndpoint != "" ||
		up.TokenEndpointAuthMethod != "" || up.PKCE != nil || up.Claims != (UpstreamClaims{}) || up.TrustEmail {
		return errors.New("endpoints, token_endpoint_auth_method, pkce, claims and trust_email are for type: oauth2 (an OIDC issuer is discovered)")
	}
	if len(up.Scopes) == 0 {
		up.Scopes = []string{"openid", "email", "profile"}
	}
	return nil
}

func (up *Upstream) finishOAuth2() error {
	if up.SAML != nil {
		return errors.New("saml: is for type: saml")
	}
	if up.Issuer != "" {
		return errors.New("issuer is for type: oidc; an oauth2 upstream has authorization_endpoint, token_endpoint and userinfo_endpoint")
	}
	for name, u := range map[string]*string{
		"authorization_endpoint": &up.AuthorizationEndpoint, "token_endpoint": &up.TokenEndpoint,
		"userinfo_endpoint": &up.UserinfoEndpoint, "emails_endpoint": &up.EmailsEndpoint,
	} {
		if *u == "" {
			if name == "emails_endpoint" {
				continue
			}
			return fmt.Errorf("needs %s", name)
		}
		p, err := url.Parse(*u)
		if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.Fragment != "" || p.User != nil {
			return fmt.Errorf("%s: must be an absolute https URL", name)
		}
		if err := requireHTTPS(*u); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	def(&up.TokenEndpointAuthMethod, "client_secret_basic")
	switch up.TokenEndpointAuthMethod {
	case "client_secret_basic", "client_secret_post":
		if up.ClientSecret == "" {
			return errors.New("needs client_secret (or token_endpoint_auth_method: none for a public client)")
		}
	case "none":
		if up.ClientSecret != "" {
			return errors.New("token_endpoint_auth_method none sends no client_secret; remove it")
		}
		if !up.UsePKCE() {
			return errors.New("a public client (token_endpoint_auth_method: none) needs pkce")
		}
	default:
		return fmt.Errorf("token_endpoint_auth_method %q: use client_secret_basic, client_secret_post or none", up.TokenEndpointAuthMethod)
	}
	c := &up.Claims
	if c.Subject == "" {
		return errors.New("needs claims.sub: the user info field with the provider's stable account ID")
	}
	if last := c.Subject[strings.LastIndex(c.Subject, ".")+1:]; strings.Contains(strings.ToLower(last), "email") ||
		c.Subject == c.Email || c.Subject == c.PreferredUsername {
		return fmt.Errorf("claims.sub %q: use the provider's stable account ID, not an email or username, which can change hands", c.Subject)
	}
	for name, p := range map[string]string{"sub": c.Subject, "email": c.Email, "email_verified": c.EmailVerified,
		"name": c.Name, "picture": c.Picture, "preferred_username": c.PreferredUsername} {
		if p != "" && !claimPathRe.MatchString(p) {
			return fmt.Errorf("claims.%s %q: a field name, or a dotted path like data.id", name, p)
		}
	}
	if c.EmailVerified != "" && up.TrustEmail {
		return errors.New("trust_email is for providers without an email_verified field; remove one of them")
	}
	if up.EmailsEndpoint != "" && (c.Email != "" || c.EmailVerified != "" || up.TrustEmail) {
		return errors.New("with emails_endpoint the email comes from it: remove claims.email, claims.email_verified and trust_email")
	}
	return nil
}
