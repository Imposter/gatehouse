// Package dpop checks DPoP proofs (RFC 9449): the JWTs a client signs with its own key to
// show that it holds the key a token is bound to. Gatehouse checks them at its token and
// userinfo endpoints, and the verifier package at resource servers. Replays (the jti) and
// server nonces are the caller's: they need state this package doesn't keep.
package dpop

import (
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/keys"
)

const (
	// HeaderName is the request header that carries a proof.
	HeaderName = "DPoP"
	// NonceHeader is the response header that hands out a server nonce.
	NonceHeader = "DPoP-Nonce"
	// Typ is the proof's JOSE typ.
	Typ = "dpop+jwt"
	// MaxJTI is the longest jti accepted.
	MaxJTI = 256
	// DefaultMaxAge is how old a proof may be when Options.MaxAge is 0.
	DefaultMaxAge = 5 * time.Minute
	// futureLeeway is how far in the future a proof's iat may be (clock skew).
	futureLeeway = 30 * time.Second
	maxProofLen  = 8 << 10
)

// Proof is a checked DPoP proof.
type Proof struct {
	// JKT is the SHA-256 JWK thumbprint (RFC 7638) of the proof's key, base64url: what a
	// bound token's cnf.jkt holds.
	JKT string
	// Key is the proof's public key.
	Key jose.JSONWebKey
	// JTI is the proof's unique ID; the caller accepts each (per key) once.
	JTI string
	// IssuedAt is the proof's iat.
	IssuedAt time.Time
	// Nonce is the proof's nonce claim, if any; the caller checks it.
	Nonce string
}

// Options say what a proof must match.
type Options struct {
	// Method and URL are the request's: htm must equal Method, and htu must equal URL
	// once both are normalised (scheme and host in lower case, default port, no query or
	// fragment).
	Method, URL string
	// AccessToken, when set, is the token presented with the proof: ath must be its hash.
	AccessToken string
	// MaxAge is how old the proof's iat may be. Default DefaultMaxAge.
	MaxAge time.Duration
	// Algorithms accepted. Default every asymmetric algorithm Gatehouse supports.
	Algorithms []jose.SignatureAlgorithm
	// Now is the time to check against. Default time.Now().
	Now time.Time
}

// Error is a proof that was refused, and why.
type Error struct{ Reason string }

func (e *Error) Error() string { return "invalid DPoP proof: " + e.Reason }

func fail(format string, a ...any) error { return &Error{Reason: fmt.Sprintf(format, a...)} }

type proofClaims struct {
	JTI   string           `json:"jti"`
	HTM   string           `json:"htm"`
	HTU   string           `json:"htu"`
	IAT   *jwt.NumericDate `json:"iat"`
	ATH   string           `json:"ath"`
	Nonce string           `json:"nonce"`
}

// Check parses and checks a proof, the value of the request's one DPoP header.
func Check(raw string, o Options) (*Proof, error) {
	if raw == "" || len(raw) > maxProofLen {
		return nil, fail("missing or too long")
	}
	algs := o.Algorithms
	if len(algs) == 0 {
		algs = keys.Supported
	}
	tok, err := jwt.ParseSigned(raw, algs)
	if err != nil || len(tok.Headers) != 1 {
		return nil, fail("not a JWS signed with an accepted asymmetric algorithm")
	}
	h := tok.Headers[0]
	if t, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(t, Typ) {
		return nil, fail("typ must be %s", Typ)
	}
	k := h.JSONWebKey
	if k == nil || !k.IsPublic() || keys.CheckClientKey(*k) != nil || !keys.KeyFits(*k, h.Algorithm) {
		return nil, fail("jwk must be a public key that suits alg")
	}
	var c proofClaims
	if err := tok.Claims(k.Key, &c); err != nil {
		return nil, fail("signature does not verify with the jwk")
	}
	if c.JTI == "" || len(c.JTI) > MaxJTI {
		return nil, fail("jti is missing or too long")
	}
	if c.HTM != o.Method {
		return nil, fail("htm does not match the request method")
	}
	want, err1 := NormalizeURL(o.URL)
	got, err2 := NormalizeURL(c.HTU)
	if err1 != nil || err2 != nil || got != want {
		return nil, fail("htu does not match the request URL")
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	maxAge := o.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	if c.IAT == nil {
		return nil, fail("no iat")
	}
	iat := c.IAT.Time()
	if iat.After(now.Add(futureLeeway)) || iat.Before(now.Add(-maxAge)) {
		return nil, fail("iat is outside the accepted window")
	}
	if o.AccessToken != "" {
		if c.ATH == "" || subtle.ConstantTimeCompare([]byte(c.ATH), []byte(TokenHash(o.AccessToken))) != 1 {
			return nil, fail("ath does not match the access token")
		}
	}
	jkt, err := Thumbprint(*k)
	if err != nil {
		return nil, fail("jwk thumbprint")
	}
	return &Proof{JKT: jkt, Key: *k, JTI: c.JTI, IssuedAt: iat, Nonce: c.Nonce}, nil
}

// Thumbprint is a key's RFC 7638 SHA-256 thumbprint, base64url without padding.
func Thumbprint(k jose.JSONWebKey) (string, error) {
	sum, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// TokenHash is the ath of an access token: its SHA-256 hash, base64url.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ValidJKT reports whether s looks like a SHA-256 JWK thumbprint (a dpop_jkt value).
func ValidJKT(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// NormalizeURL is the form two spellings of an htu share (RFC 9449 §4.3, RFC 3986 §6.2.2
// and §6.2.3): an absolute http(s) URL with the scheme and host in lower case, no default
// port, "/" for an empty path, and no query or fragment.
func NormalizeURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "https" && scheme != "http") || u.Host == "" || u.User != nil {
		return "", errors.New("not an absolute http(s) URL")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && !(scheme == "https" && p == "443") && !(scheme == "http" && p == "80") {
		host += ":" + p
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}
