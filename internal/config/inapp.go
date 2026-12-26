package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Imposter/gatehouse/internal/keys"
)

// apkKeyHash is a passkey origin of an Android app: the unpadded base64url SHA-256 of its
// signing certificate.
var apkKeyHash = regexp.MustCompile(`^android:apk-key-hash:[A-Za-z0-9_-]{43}$`)

// finishInApp checks a client's in-app sign-in settings (in_app_sign_in, passkey_origins).
func (c *Config) finishInApp(cl *Client) error {
	if !cl.InAppSignIn {
		if cl.Attestation != nil {
			return errors.New("attestation is for clients with in_app_sign_in: true")
		}
		if len(cl.PasskeyOrigins) > 0 {
			return errors.New("passkey_origins is for clients with in_app_sign_in: true")
		}
		return nil
	}
	switch {
	case !cl.AllowsGrant(GrantAuthCode):
		return errors.New("in_app_sign_in is for clients with the authorization_code grant")
	case !cl.FirstParty:
		return errors.New("in_app_sign_in needs first_party: true: only your own apps may collect people's passwords, and there is no consent page in the app")
	case cl.RequireSignedRequestObject:
		return errors.New("in_app_sign_in can't be combined with require_signed_request_object: the app's requests aren't request objects")
	case cl.BackchannelLogoutSessionRequired:
		return errors.New("in_app_sign_in can't be combined with backchannel_logout_session_required: an in-app sign-in has no session for a logout token to name")
	}
	for i, o := range cl.PasskeyOrigins {
		if o != "https://"+c.Passkeys.RPID && !apkKeyHash.MatchString(o) {
			return fmt.Errorf("passkey_origins: %q is not https://%s (the passkey RP ID, for Apple platforms) or android:apk-key-hash:<base64url SHA-256 of the signing certificate>", o, c.Passkeys.RPID)
		}
		if slices.Contains(cl.PasskeyOrigins[:i], o) {
			return fmt.Errorf("passkey_origins: %q is listed twice", o)
		}
	}
	if cl.Attestation != nil {
		if err := cl.Attestation.finish(); err != nil {
			return fmt.Errorf("attestation: %w", err)
		}
	}
	return nil
}

// InAppSignIn reports whether any client may sign people in on its own screens.
func (c *Config) InAppSignIn() bool {
	return slices.ContainsFunc(c.Clients, func(cl *Client) bool { return cl.InAppSignIn })
}

// Attestation is what a client's app must prove about itself in in-app sign-in (attestation).
type Attestation struct {
	// Mode: What happens without a valid attestation: required sends the sign-in to the
	// browser, report only records it in the audit log.
	Mode string `yaml:"mode" json:"mode,omitempty" default:"required" docs:"in-app-sign-in.md#app-attestation"`
	// Apple app IDs: The app's IDs on Apple platforms, checked with App Attest: the team ID, a
	// dot and the bundle ID.
	AppleAppIDs []string `yaml:"apple_app_ids" json:"apple_app_ids,omitempty" example:"ABCDE12345.com.example.app" docs:"in-app-sign-in.md#apple"`
	// Allow Apple development builds: Also accepts builds run from Xcode. Only for testing:
	// anyone on your team can make one.
	AppleDevelopment bool `yaml:"apple_development" json:"apple_development,omitempty" advanced:"true" docs:"in-app-sign-in.md#apple"`
	// Android packages: The app's package names on Android, checked with hardware key
	// attestation. Needs the signing certificates too.
	AndroidPackages []string `yaml:"android_packages" json:"android_packages,omitempty" example:"com.example.app" docs:"in-app-sign-in.md#android"`
	// Android signing certificates: The SHA-256 fingerprints (hex) of the certificates the
	// Android app may be signed with. With Play App Signing, that is Google's.
	AndroidCertificates []string `yaml:"android_certificates" json:"android_certificates,omitempty" docs:"in-app-sign-in.md#android"`
	// Attester JWKS URL: An https URL with the public keys of a service of your own that checks
	// the app and signs its client attestations. Alone or beside the platforms above.
	JWKSURI string `yaml:"jwks_uri" json:"jwks_uri,omitempty" example:"https://apps.example.com/jwks.json" advanced:"true" docs:"in-app-sign-in.md#your-own-attester"`
	// Attester public keys: Your own service's public keys inline, as a JWK Set (JSON or YAML),
	// instead of a URL.
	JWKS any `yaml:"jwks" json:"jwks,omitempty" advanced:"true" docs:"in-app-sign-in.md#your-own-attester"`

	jwks *jose.JSONWebKeySet
}

// Attestation modes.
const (
	AttestationRequired = "required"
	AttestationReport   = "report"
)

var (
	appleAppID     = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9][A-Za-z0-9.-]*$`)
	androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	sha256Hex      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (a *Attestation) finish() error {
	switch a.Mode {
	case "", AttestationRequired, AttestationReport:
	default:
		return fmt.Errorf("mode: %q is not supported (required or report)", a.Mode)
	}
	if !a.Apple() && !a.Android() && !a.Attester() {
		return errors.New("set apple_app_ids, android_packages with android_certificates, or your own attester's jwks_uri")
	}
	for _, id := range a.AppleAppIDs {
		if !appleAppID.MatchString(id) {
			return fmt.Errorf("apple_app_ids: %q is not a 10-character team ID, a dot and a bundle ID", id)
		}
	}
	if a.AppleDevelopment && !a.Apple() {
		return errors.New("apple_development needs apple_app_ids")
	}
	if (len(a.AndroidPackages) > 0) != (len(a.AndroidCertificates) > 0) {
		return errors.New("android_packages and android_certificates go together: anyone can use your package name in an app they sign themselves")
	}
	for _, p := range a.AndroidPackages {
		if !androidPackage.MatchString(p) {
			return fmt.Errorf("android_packages: %q is not a package name", p)
		}
	}
	for i, c := range a.AndroidCertificates { // (keytool and Play write AB:CD:...)
		c = strings.ToLower(strings.ReplaceAll(c, ":", ""))
		if !sha256Hex.MatchString(c) {
			return fmt.Errorf("android_certificates: %q is not a SHA-256 fingerprint in hex", a.AndroidCertificates[i])
		}
		a.AndroidCertificates[i] = c
	}
	if a.JWKSURI != "" {
		if a.JWKS != nil {
			return errors.New("set jwks or jwks_uri, not both")
		}
		return ParseJWKSURI(a.JWKSURI)
	}
	if a.JWKS != nil {
		raw, err := json.Marshal(a.JWKS)
		if err == nil {
			a.jwks, err = keys.ParseClientJWKS(raw)
		}
		if err != nil {
			return fmt.Errorf("jwks: %w", err)
		}
	}
	return nil
}

// Required reports whether in-app sign-in needs a valid attestation.
func (a *Attestation) Required() bool { return a != nil && a.Mode != AttestationReport }

// Apple, Android and Attester report who may vouch for the app.
func (a *Attestation) Apple() bool    { return len(a.AppleAppIDs) > 0 }
func (a *Attestation) Android() bool  { return len(a.AndroidPackages) > 0 }
func (a *Attestation) Attester() bool { return a.JWKSURI != "" || a.JWKS != nil }

// KeySet is the attester's inline keys, or nil.
func (a *Attestation) KeySet() *jose.JSONWebKeySet { return a.jwks }

// AppAttestation reports whether any client asks for app attestation.
func (c *Config) AppAttestation() bool {
	return slices.ContainsFunc(c.Clients, func(cl *Client) bool { return cl.Attestation != nil })
}
