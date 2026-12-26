package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Imposter/gatehouse/internal/store"
)

func (s *Server) newWebAuthn() (*webauthn.WebAuthn, error) {
	iu, _ := url.Parse(s.cfg().Issuer)
	return s.webAuthnFor([]string{iu.Scheme + "://" + iu.Host})
}

// webAuthnFor takes passkey answers from these origins only.
func (s *Server) webAuthnFor(origins []string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          s.cfg().Passkeys.RPID,
		RPDisplayName: s.cfg().Passkeys.RPName,
		RPOrigins:     origins,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute},
		},
	})
}

// waUser adapts a Gatehouse user and their passkeys to go-webauthn. The user handle is
// the Gatehouse user ID (random, not personal data).
type waUser struct {
	u     *store.User
	keys  []*store.Passkey
	creds []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte { return []byte(w.u.ID) }
func (w *waUser) WebAuthnName() string {
	if w.u.Email != "" {
		return w.u.Email
	}
	return w.u.ID
}
func (w *waUser) WebAuthnDisplayName() string {
	if w.u.Name != "" {
		return w.u.Name
	}
	return w.WebAuthnName()
}
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

func (s *Server) waUserFor(ctx context.Context, u *store.User) (*waUser, error) {
	keys, err := s.store.Passkeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	w := &waUser{u: u, keys: keys}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal(k.Credential, &c); err != nil {
			return nil, err
		}
		w.creds = append(w.creds, c)
	}
	return w, nil
}

func passkeyID(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// savePasskeyUse stores the updated sign counter and flags after a login.
func (s *Server) savePasskeyUse(ctx context.Context, cred *webauthn.Credential) error {
	if cred.Authenticator.CloneWarning {
		return errors.New("passkey sign counter went backwards (possible cloned authenticator)")
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	return s.store.UpdatePasskeyCredential(ctx, passkeyID(cred.ID), raw)
}

// passkeyLoginOptions starts a WebAuthn assertion. With user set it is a second factor for
// that user (their credentials only); otherwise it is a usernameless passkey sign-in, which
// requires user verification (biometrics or PIN) so the passkey alone is two factors.
func (s *Server) passkeyLoginOptions(ctx context.Context, wa *webauthn.WebAuthn, key string, user *store.User) (*protocol.CredentialAssertion, error) {
	var opts *protocol.CredentialAssertion
	var sess *webauthn.SessionData
	var err error
	kind := "passkey_login"
	if user != nil {
		wu, err2 := s.waUserFor(ctx, user)
		if err2 != nil {
			return nil, err2
		}
		if len(wu.creds) == 0 {
			return nil, store.ErrNotFound
		}
		kind = "passkey_mfa"
		opts, sess, err = wa.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationPreferred))
	} else {
		opts, sess, err = wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(sess)
	uid := ""
	if user != nil {
		uid = user.ID
	}
	if err := s.store.PutChallenge(ctx, key, uid, kind, raw, 5*time.Minute); err != nil {
		return nil, err
	}
	return opts, nil
}

// finishPasskeyLogin checks the assertion and returns the user it proves.
func (s *Server) finishPasskeyLogin(ctx context.Context, wa *webauthn.WebAuthn, key string, user *store.User, body []byte) (*store.User, error) {
	kind := "passkey_login"
	if user != nil {
		kind = "passkey_mfa"
	}
	uid, raw, err := s.store.TakeChallenge(ctx, key, kind)
	if err != nil {
		return nil, err
	}
	var sess webauthn.SessionData
	if err := json.Unmarshal(raw, &sess); err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, err
	}
	if user != nil {
		if uid != user.ID {
			return nil, store.ErrNotFound
		}
		wu, err := s.waUserFor(ctx, user)
		if err != nil {
			return nil, err
		}
		cred, err := wa.ValidateLogin(wu, sess, parsed)
		if err != nil {
			return nil, err
		}
		return user, s.savePasskeyUse(ctx, cred)
	}
	var found *store.User
	_, cred, err := wa.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := s.store.User(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		found = u
		return s.waUserFor(ctx, u)
	}, sess, parsed)
	if err != nil {
		return nil, err
	}
	return found, s.savePasskeyUse(ctx, cred)
}
