// Package otp is one-time codes from authenticator apps (TOTP), and recovery codes.
package otp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP per RFC 6238: SHA-1, 6 digits, 30-second steps, one step of clock drift either way.
// SHA-1 is what every authenticator app supports; HMAC-SHA1 is not affected by SHA-1
// collisions.

// Step is how many seconds one code lasts.
const Step = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Encode writes a secret the way people type it into an app: base32.
func Encode(secret []byte) string { return b32.EncodeToString(secret) }

// Decode is the reverse of Encode.
func Decode(s string) ([]byte, error) { return b32.DecodeString(s) }

// NewSecret returns a random secret.
func NewSecret() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	return b
}

// Code is the code for a step (the Unix time divided by Step).
func Code(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// Match returns the step the typed code belongs to, or 0.
func Match(secret []byte, code string, now time.Time) int64 {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0
	}
	cur := now.Unix() / Step
	for _, st := range []int64{cur, cur - 1, cur + 1} {
		if hmac.Equal([]byte(Code(secret, st)), []byte(code)) {
			return st
		}
	}
	return 0
}

// URI is what the QR code for an authenticator app holds.
func URI(secret []byte, issuer, account string) string {
	q := url.Values{"secret": {Encode(secret)}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
}

// NewRecoveryCodes returns ten single-use codes like "k7wq-3m9x-p2rt", to be stored hashed.
func NewRecoveryCodes() []string {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	out := make([]string, 10)
	for i := range out {
		b := make([]byte, 12)
		rand.Read(b)
		var sb strings.Builder
		for j, c := range b {
			if j > 0 && j%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[int(c)%len(alphabet)])
		}
		out[i] = sb.String()
	}
	return out
}

// NormalizeRecoveryCode is the form a recovery code is hashed in, however it was typed.
func NormalizeRecoveryCode(c string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(c)))
}
