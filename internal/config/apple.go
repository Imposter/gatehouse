package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// UpstreamApple is Sign in with Apple (an upstream of type apple). Its client ID is the
// Services ID. Apple's client secret is a JWT the client signs, so instead of one the
// configuration has the key, and Gatehouse signs a short-lived one for each request.
type UpstreamApple struct {
	// Team ID: The 10-character ID of your Apple developer team, from the membership details
	// of your developer account.
	TeamID string `yaml:"team_id" example:"DEF123GHIJ"`
	// Key ID: The 10-character ID of the private key, shown beside the key in your developer
	// account.
	KeyID string `yaml:"key_id" example:"ABC123DEFG"`
	// Private key: The contents of the .p8 file Apple gave you with the key, for example from
	// `${NAME}`. Line breaks don't matter.
	PrivateKey string `yaml:"private_key" file:"private_key_file"`
	// Private key file: The .p8 file itself, in place of private_key. Relative paths are from
	// the config file's directory.
	PrivateKeyFile string `yaml:"private_key_file" example:"/run/secrets/apple-signin.p8"`

	key *ecdsa.PrivateKey
}

// UpstreamAppleType is the type of a Sign in with Apple upstream.
const UpstreamAppleType = "apple"

// appleName is what the provider is called unless the configuration says otherwise.
const appleName = "Apple"

// appleScopes are the scopes Apple has.
var appleScopes = []string{"name", "email"}

var appleIDRe = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// IsApple reports whether the upstream is Sign in with Apple.
func (u *Upstream) IsApple() bool { return u.Type == UpstreamAppleType }

// Key is the private key client secrets are signed with.
func (a *UpstreamApple) Key() *ecdsa.PrivateKey { return a.key }

func (up *Upstream) finishApple(baseDir string) error {
	if up.SAML != nil {
		return errors.New("saml: is for type: saml")
	}
	if up.Issuer != "" || up.AuthorizationEndpoint != "" || up.TokenEndpoint != "" || up.UserinfoEndpoint != "" || up.EmailsEndpoint != "" ||
		up.TokenEndpointAuthMethod != "" || up.PKCE != nil || up.Claims != (UpstreamClaims{}) || up.TrustEmail {
		return errors.New("issuer, endpoints, token_endpoint_auth_method, pkce, claims and trust_email aren't for type: apple (they are Apple's)")
	}
	if up.ClientSecret != "" {
		return errors.New("type apple takes no client_secret: Gatehouse signs it with apple.private_key")
	}
	a := up.Apple
	if a == nil {
		return errors.New("needs apple: with team_id, key_id and private_key (or private_key_file)")
	}
	if !appleIDRe.MatchString(a.TeamID) || !appleIDRe.MatchString(a.KeyID) {
		return errors.New("apple.team_id and apple.key_id are 10 capital letters and digits each")
	}
	if a.PrivateKey != "" && a.PrivateKeyFile != "" {
		return errors.New("apple: set private_key or private_key_file, not both")
	}
	if a.PrivateKeyFile != "" {
		k, err := readSecretFile(baseDir, a.PrivateKeyFile)
		if err != nil {
			return fmt.Errorf("apple.private_key_file: %w", err)
		}
		a.PrivateKey = k
	}
	key, err := parseP8(a.PrivateKey)
	if err != nil {
		return fmt.Errorf("apple.private_key: %w", err)
	}
	a.key = key
	if len(up.Scopes) == 0 {
		up.Scopes = slices.Clone(appleScopes)
	}
	for _, s := range up.Scopes {
		if !slices.Contains(appleScopes, s) {
			return fmt.Errorf("scope %q: Apple has only name and email", s)
		}
	}
	return nil
}

const (
	pemBegin = "-----BEGIN PRIVATE KEY-----"
	pemEnd   = "-----END PRIVATE KEY-----"
)

// parseP8 reads the PKCS #8 PEM of a P-256 key. It is lenient about line breaks, which an
// environment variable or a YAML string often loses, turns into spaces or writes as \n. Its
// errors never include any of the key.
func parseP8(s string) (*ecdsa.PrivateKey, error) {
	_, rest, ok := strings.Cut(s, pemBegin)
	body, _, ok2 := strings.Cut(rest, pemEnd)
	if !ok || !ok2 {
		return nil, errors.New("not the contents of a .p8 file (PEM, from BEGIN PRIVATE KEY to END PRIVATE KEY)")
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(strings.ReplaceAll(body, `\n`, "\n")), ""))
	if err != nil {
		return nil, errors.New("not valid base64 inside the PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("not a PKCS #8 private key")
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key, which Apple's are")
	}
	return ec, nil
}
