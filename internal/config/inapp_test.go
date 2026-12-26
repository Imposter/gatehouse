package config

import (
	"strings"
	"testing"
)

func TestInAppSignIn(t *testing.T) {
	const apk = "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	client := func(more string) string {
		return base + "passkeys: {rp_id: example.com}\nclients: [{client_id: app, redirect_uris: [\"com.example.app:/cb\"], access: {any_user: true}, " + more + "}]\n"
	}
	cfg, err := Parse([]byte(client(`first_party: true, in_app_sign_in: true, passkey_origins: ["https://example.com", "`+apk+`"]`)), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.InAppSignIn() || !cfg.Client("app").InAppSignIn {
		t.Error("not on")
	}
	// first_party alone is not enough.
	if cfg, err = Parse([]byte(client(`first_party: true`)), t.TempDir()); err != nil || cfg.InAppSignIn() {
		t.Errorf("first_party turned it on (%v)", err)
	}
	for want, more := range map[string]string{
		"needs first_party":                         `in_app_sign_in: true`,
		"require_signed_request_object":             `first_party: true, in_app_sign_in: true, require_signed_request_object: true, jwks_uri: "https://a.example.com/jwks"`,
		"backchannel_logout_session_required":       `first_party: true, in_app_sign_in: true, backchannel_logout_uri: "https://a.example.com/out", backchannel_logout_session_required: true`,
		"for clients with in_app_sign_in":           `first_party: true, passkey_origins: ["https://example.com"]`,
		`"https://evil.example.com" is not`:         `first_party: true, in_app_sign_in: true, passkey_origins: ["https://evil.example.com"]`,
		`"http://example.com" is not`:               `first_party: true, in_app_sign_in: true, passkey_origins: ["http://example.com"]`,
		`"android:apk-key-hash:AA:BB" is not`:       `first_party: true, in_app_sign_in: true, passkey_origins: ["android:apk-key-hash:AA:BB"]`,
		"listed twice":                              `first_party: true, in_app_sign_in: true, passkey_origins: ["` + apk + `", "` + apk + `"]`,
		"attestation is for clients":                `first_party: true, attestation: {apple_app_ids: [ABCDE12345.com.example.app]}`,
		"set apple_app_ids":                         `first_party: true, in_app_sign_in: true, attestation: {}`,
		`mode: "strict" is not`:                     `first_party: true, in_app_sign_in: true, attestation: {mode: strict, apple_app_ids: [ABCDE12345.com.example.app]}`,
		"is not a 10-character team ID":             `first_party: true, in_app_sign_in: true, attestation: {apple_app_ids: [com.example.app]}`,
		"apple_development needs":                   `first_party: true, in_app_sign_in: true, attestation: {apple_development: true, jwks_uri: "https://a.example.com/k"}`,
		"go together":                               `first_party: true, in_app_sign_in: true, attestation: {android_packages: [com.example.app]}`,
		"is not a package name":                     `first_party: true, in_app_sign_in: true, attestation: {android_packages: [app], android_certificates: [ab]}`,
		"is not a SHA-256 fingerprint":              `first_party: true, in_app_sign_in: true, attestation: {android_packages: [com.example.app], android_certificates: [ab]}`,
		"jwks_uri must be an https URL":             `first_party: true, in_app_sign_in: true, attestation: {jwks_uri: "http://a.example.com/k"}`,
		"clients with the authorization_code grant": `first_party: true, in_app_sign_in: true, grant_types: ["urn:ietf:params:oauth:grant-type:device_code"]`,
	} {
		raw := client(more)
		if strings.Contains(more, "device_code") {
			raw = strings.Replace(raw, `redirect_uris: ["com.example.app:/cb"], `, "", 1)
		}
		if _, err := Parse([]byte(raw), t.TempDir()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
