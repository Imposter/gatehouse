package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// apkKeyHash is a passkey origin of an Android app: the unpadded base64url SHA-256 of its
// signing certificate.
var apkKeyHash = regexp.MustCompile(`^android:apk-key-hash:[A-Za-z0-9_-]{43}$`)

// finishInApp checks a client's in-app sign-in settings (in_app_sign_in, passkey_origins).
func (c *Config) finishInApp(cl *Client) error {
	if !cl.InAppSignIn {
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
	return nil
}

// InAppSignIn reports whether any client may sign people in on its own screens.
func (c *Config) InAppSignIn() bool {
	return slices.ContainsFunc(c.Clients, func(cl *Client) bool { return cl.InAppSignIn })
}
