package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/store"
)

// Second factors and the authentication method references (RFC 8176) sign-ins record.
//
// A session's amr lists how its user signed in: pwd (a password), otp (a one-time code),
// hwk and user (a passkey), fed (an upstream provider), email (a code or link sent by
// email), sms (a code sent by text message) and mfa (two independent factors).

// Second-factor methods, as the UI and the API name them.
const (
	factorTOTP     = "totp"
	factorPasskey  = "passkey"
	factorRecovery = "recovery"
	factorEmail    = "email"
	factorSMS      = "sms"
)

// joinAMR merges method references, each once, in order.
func joinAMR(parts ...string) string {
	var out []string
	for _, p := range parts {
		for _, f := range strings.Fields(p) {
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return strings.Join(out, " ")
}

// factorAMR is what a second factor adds to a sign-in's amr.
func factorAMR(method string) string {
	switch method {
	case factorTOTP:
		return "otp mfa"
	case factorPasskey:
		return "hwk mfa"
	case factorEmail:
		return "otp email mfa"
	case factorSMS:
		return "sms mfa"
	default: // recovery codes
		return "mfa"
	}
}

// secondFactors lists the second steps user can take, and whether they enrolled one
// themselves (an authenticator app, a passkey or a phone number for text messages). An
// enrolled factor makes the second step due after every password. An emailed code (with
// local.email_code.second_factor) is offered beside the enrolled ones, and when a second
// factor is required (by policy or an ACR level), but never makes a second step due by
// itself. Recovery codes go with an enrolled factor.
func (s *Server) secondFactors(ctx context.Context, u *store.User) (methods []string, enrolled bool) {
	if _, err := s.store.TOTPSecret(ctx, u.ID); err == nil {
		methods = append(methods, factorTOTP)
	}
	if s.cfg.PasskeysEnabled() {
		if keys, _ := s.store.Passkeys(ctx, u.ID); len(keys) > 0 {
			methods = append(methods, factorPasskey)
		}
	}
	if s.smsSecondFactor(u) {
		methods = append(methods, factorSMS)
	}
	enrolled = len(methods) > 0
	if s.cfg.EmailSecondFactor() && u.Email != "" && u.EmailVerified {
		methods = append(methods, factorEmail)
	}
	if enrolled {
		if n, _ := s.store.RecoveryCodesLeft(ctx, u.ID); n > 0 {
			methods = append(methods, factorRecovery)
		}
	}
	return methods, enrolled
}

// mfaMethods lists the second factors a user can use now (see secondFactors).
func (s *Server) mfaMethods(ctx context.Context, userID string) []string {
	u, err := s.store.User(ctx, userID)
	if err != nil {
		return nil
	}
	m, _ := s.secondFactors(ctx, u)
	return m
}

// hasEnrolledFactor reports whether the user still has a factor of their own (see
// secondFactors): without one, recovery codes have nothing to recover.
func (s *Server) hasEnrolledFactor(ctx context.Context, userID string) bool {
	u, err := s.store.User(ctx, userID)
	if err != nil {
		return false
	}
	_, enrolled := s.secondFactors(ctx, u)
	return enrolled
}

// ---- one-time codes ------------------------------------------------------------------------

// maxCodeAttempts is how many guesses one sent code allows.
const maxCodeAttempts = 5

// newDigits returns a random code of n decimal digits.
func newDigits(n int) string {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
	v, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic(err) // crypto/rand doesn't fail
	}
	return fmt.Sprintf("%0*d", n, v)
}

// codeHash is the stored form of a code: an HMAC under a key derived from secret.key, bound
// to what the code is for, so a database copy doesn't give six-digit codes away.
func (s *Server) codeHash(key, code string) string {
	m := hmac.New(sha256.New, s.box.subkey("login-codes"))
	m.Write([]byte(key + "\x00" + code))
	return hex.EncodeToString(m.Sum(nil))
}

// codeMatches compares a typed code with the stored hash in constant time.
func (s *Server) codeMatches(c *store.LoginCode, typed string) bool {
	typed = strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		if r == ' ' || r == '-' {
			return -1
		}
		return 'x' // anything else can't match
	}, typed)
	if typed == "" || len(typed) > 16 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.codeHash(c.Key, typed)), []byte(c.CodeHash)) == 1
}
