// Package keys holds the RS256 signing keys, the published JWKS, and JWT signing.
package keys

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	Alg       = jose.RS256
	TypAccess = "at+jwt" // RFC 9068
	TypID     = "JWT"
	TypLogout = "logout+jwt"
	keyBits   = 3072
)

type Set struct {
	current *rsa.PrivateKey
	kid     string
	public  []jose.JSONWebKey
	byKID   map[string]*rsa.PublicKey
	signers map[string]jose.Signer // by typ
}

// GeneratePEM returns a new RSA private key in PKCS#8 PEM.
func GeneratePEM() ([]byte, error) {
	k, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// Load reads the signing key from path, generating it (mode 0600) if it doesn't exist.
// previous are PEM files whose public keys stay in the JWKS after a rotation.
func Load(path string, previous []string) (*Set, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if raw, err = GeneratePEM(); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(raw); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return FromPEM(raw, previous...)
}

// FromPEM builds a key set from a PEM private key and optional previous key files.
func FromPEM(current []byte, previous ...string) (*Set, error) {
	priv, err := parsePrivate(current)
	if err != nil {
		return nil, err
	}
	s := &Set{current: priv, byKID: map[string]*rsa.PublicKey{}, signers: map[string]jose.Signer{}}
	s.kid, err = s.add(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	for _, p := range previous {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		pub, err := parsePublic(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if _, err := s.add(pub); err != nil {
			return nil, err
		}
	}
	for _, typ := range []string{TypAccess, TypID, TypLogout} {
		opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", s.kid)
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: Alg, Key: priv}, opts)
		if err != nil {
			return nil, err
		}
		s.signers[typ] = sig
	}
	return s, nil
}

func (s *Set) add(pub *rsa.PublicKey) (string, error) {
	jwk := jose.JSONWebKey{Key: pub, Algorithm: string(Alg), Use: "sig"}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	kid := base64.RawURLEncoding.EncodeToString(tp)
	if _, dup := s.byKID[kid]; dup {
		return kid, nil
	}
	jwk.KeyID = kid
	s.public = append(s.public, jwk)
	s.byKID[kid] = pub
	return kid, nil
}

func parsePrivate(raw []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("signing key: no PEM block")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("signing key: unexpected PEM type %q", block.Type)
	}
	if err != nil {
		return nil, err
	}
	rk, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("signing key must be RSA")
	}
	if rk.N.BitLen() < 2048 {
		return nil, errors.New("signing key must be at least 2048 bits")
	}
	return rk, nil
}

func parsePublic(raw []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if block.Type != "PUBLIC KEY" {
		priv, err := parsePrivate(raw)
		if err != nil {
			return nil, err
		}
		return &priv.PublicKey, nil
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("key must be RSA")
	}
	return rk, nil
}

func (s *Set) KID() string { return s.kid }

// JWKS returns the public keys to publish.
func (s *Set) JWKS() jose.JSONWebKeySet { return jose.JSONWebKeySet{Keys: s.public} }

// Sign serializes claims as a JWT with the given typ header.
func (s *Set) Sign(typ string, claims any) (string, error) {
	sig, ok := s.signers[typ]
	if !ok {
		return "", fmt.Errorf("unknown token type %q", typ)
	}
	return jwt.Signed(sig).Claims(claims).Serialize()
}

// Verify checks the signature and typ of one of our own tokens and decodes its claims.
// Callers check iss, aud and exp.
func (s *Set) Verify(token, typ string, dest any) error {
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{Alg})
	if err != nil {
		return err
	}
	if len(tok.Headers) != 1 {
		return errors.New("unexpected JWS headers")
	}
	h := tok.Headers[0]
	if t, _ := h.ExtraHeaders[jose.HeaderType].(string); t != typ {
		return errors.New("wrong token type")
	}
	pub, ok := s.byKID[h.KeyID]
	if !ok {
		return errors.New("unknown key")
	}
	return tok.Claims(pub, dest)
}
