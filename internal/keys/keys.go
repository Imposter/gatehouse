// Package keys holds Gatehouse's signing keys, the published JWKS, and JWT signing.
//
// Every asymmetric JOSE algorithm is supported: RS256/384/512, PS256/384/512,
// ES256/384/512 and EdDSA (Ed25519). Each algorithm has its own key, so no key is ever
// used with two algorithms. Shared-secret (HS*) and unsigned ("none") tokens are not
// supported at all.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	TypAccess = "at+jwt" // RFC 9068
	TypID     = "JWT"
	TypLogout = "logout+jwt"
	// TypClientAttestation: draft-ietf-oauth-attestation-based-client-auth.
	TypClientAttestation = "oauth-client-attestation+jwt"
	rsaBits              = 3072
)

// Supported lists every algorithm Gatehouse can sign with, strongest-supported first.
var Supported = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
}

// ParseAlg checks an algorithm name ("ES256", "EdDSA", ...).
func ParseAlg(name string) (jose.SignatureAlgorithm, error) {
	for _, a := range Supported {
		if strings.EqualFold(string(a), name) {
			return a, nil
		}
	}
	return "", fmt.Errorf("unsupported signing algorithm %q (use one of %v)", name, Supported)
}

type key struct {
	alg    jose.SignatureAlgorithm
	kid    string
	public crypto.PublicKey
}

type Set struct {
	def     jose.SignatureAlgorithm
	algs    []jose.SignatureAlgorithm // enabled, in config order
	current map[jose.SignatureAlgorithm]*key
	byKID   map[string]*key
	public  []jose.JSONWebKey
	signers map[jose.SignatureAlgorithm]map[string]jose.Signer // alg -> typ -> signer
}

// Generate makes a new private key suitable for alg.
func Generate(alg jose.SignatureAlgorithm) (crypto.Signer, error) {
	switch alg {
	case jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
		return rsa.GenerateKey(rand.Reader, rsaBits)
	case jose.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jose.ES384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case jose.ES512:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case jose.EdDSA:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	return nil, fmt.Errorf("unsupported algorithm %q", alg)
}

// GeneratePEM returns a new private key for alg in PKCS#8 PEM.
func GeneratePEM(alg jose.SignatureAlgorithm) ([]byte, error) {
	k, err := Generate(alg)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// FileName is where Load keeps the key for alg inside the keys directory.
func FileName(alg jose.SignatureAlgorithm) string { return strings.ToLower(string(alg)) + ".pem" }

// Previous is a retired key whose public half stays in the JWKS so tokens it signed
// still verify. Written in config as "path" (algorithm inferred; RSA means RS256) or
// "ALG:path".
type Previous struct {
	Alg  jose.SignatureAlgorithm
	Path string
}

func ParsePrevious(s string) (Previous, error) {
	if name, path, ok := strings.Cut(s, ":"); ok && !strings.ContainsAny(name, `/\.`) {
		alg, err := ParseAlg(name)
		return Previous{Alg: alg, Path: path}, err
	}
	return Previous{Path: s}, nil
}

// Load reads (or generates, mode 0600) one key per enabled algorithm in dir.
func Load(dir string, algs []jose.SignatureAlgorithm, def jose.SignatureAlgorithm, previous []Previous) (*Set, error) {
	if len(algs) == 0 {
		return nil, errors.New("no signing algorithms enabled")
	}
	if !slices.Contains(algs, def) {
		return nil, fmt.Errorf("default signing algorithm %s is not enabled", def)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Set{def: def, algs: algs, current: map[jose.SignatureAlgorithm]*key{}, byKID: map[string]*key{}, signers: map[jose.SignatureAlgorithm]map[string]jose.Signer{}}
	for _, alg := range algs {
		priv, err := loadOrCreate(filepath.Join(dir, FileName(alg)), alg)
		if err != nil {
			return nil, err
		}
		if err := s.addCurrent(alg, priv); err != nil {
			return nil, err
		}
	}
	for _, p := range previous {
		raw, err := os.ReadFile(p.Path)
		if err != nil {
			return nil, err
		}
		pub, err := parsePublic(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.Path, err)
		}
		alg := p.Alg
		if alg == "" {
			alg = inferAlg(pub)
		}
		if err := checkKeyAlg(pub, alg); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Path, err)
		}
		if _, err := s.add(alg, pub); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func loadOrCreate(path string, alg jose.SignatureAlgorithm) (crypto.Signer, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if raw, err = GeneratePEM(alg); err != nil {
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
	priv, err := parsePrivate(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := checkKeyAlg(priv.Public(), alg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return priv, nil
}

func (s *Set) addCurrent(alg jose.SignatureAlgorithm, priv crypto.Signer) error {
	k, err := s.add(alg, priv.Public())
	if err != nil {
		return err
	}
	s.current[alg] = k
	s.signers[alg] = map[string]jose.Signer{}
	for _, typ := range []string{TypAccess, TypID, TypLogout, TypClientAttestation} {
		opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", k.kid)
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: priv}, opts)
		if err != nil {
			return err
		}
		s.signers[alg][typ] = sig
	}
	return nil
}

func (s *Set) add(alg jose.SignatureAlgorithm, pub crypto.PublicKey) (*key, error) {
	jwk := jose.JSONWebKey{Key: pub, Algorithm: string(alg), Use: "sig"}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	kid := base64.RawURLEncoding.EncodeToString(tp)
	if k, dup := s.byKID[kid]; dup {
		if k.alg != alg {
			return nil, fmt.Errorf("the same key is configured for %s and %s; each algorithm needs its own key", k.alg, alg)
		}
		return k, nil
	}
	jwk.KeyID = kid
	k := &key{alg: alg, kid: kid, public: pub}
	s.public = append(s.public, jwk)
	s.byKID[kid] = k
	return k, nil
}

func inferAlg(pub crypto.PublicKey) jose.SignatureAlgorithm {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P384():
			return jose.ES384
		case elliptic.P521():
			return jose.ES512
		}
		return jose.ES256
	case ed25519.PublicKey:
		return jose.EdDSA
	}
	return jose.RS256
}

func checkKeyAlg(pub crypto.PublicKey, alg jose.SignatureAlgorithm) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if !strings.HasPrefix(string(alg), "RS") && !strings.HasPrefix(string(alg), "PS") {
			return fmt.Errorf("an RSA key can't sign %s", alg)
		}
		if k.N.BitLen() < 2048 {
			return errors.New("RSA keys must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		want := map[jose.SignatureAlgorithm]elliptic.Curve{jose.ES256: elliptic.P256(), jose.ES384: elliptic.P384(), jose.ES512: elliptic.P521()}[alg]
		if want == nil || k.Curve != want {
			return fmt.Errorf("this EC key's curve doesn't match %s", alg)
		}
	case ed25519.PublicKey:
		if alg != jose.EdDSA {
			return fmt.Errorf("an Ed25519 key can't sign %s", alg)
		}
	default:
		return errors.New("unsupported key type")
	}
	return nil
}

func parsePrivate(raw []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	var k any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unexpected PEM type %q", block.Type)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return signer, nil
}

func parsePublic(raw []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if block.Type == "PUBLIC KEY" {
		return x509.ParsePKIXPublicKey(block.Bytes)
	}
	priv, err := parsePrivate(raw)
	if err != nil {
		return nil, err
	}
	return priv.Public(), nil
}

// Default is the algorithm used when a client or resource doesn't ask for one.
func (s *Set) Default() jose.SignatureAlgorithm { return s.def }

// Algorithms are the enabled algorithms (for discovery metadata).
func (s *Set) Algorithms() []string {
	out := make([]string, len(s.algs))
	for i, a := range s.algs {
		out[i] = string(a)
	}
	return out
}

// Enabled reports whether alg can be used.
func (s *Set) Enabled(alg string) bool {
	_, ok := s.current[jose.SignatureAlgorithm(alg)]
	return ok
}

// KID is the key ID of the default algorithm's current key.
func (s *Set) KID() string { return s.current[s.def].kid }

// JWKS returns the public keys to publish.
func (s *Set) JWKS() jose.JSONWebKeySet { return jose.JSONWebKeySet{Keys: s.public} }

// Sign serializes claims as a JWT with the given typ header, using alg ("" = default).
func (s *Set) Sign(typ string, claims any, alg ...string) (string, error) {
	a := s.def
	if len(alg) > 0 && alg[0] != "" {
		a = jose.SignatureAlgorithm(alg[0])
	}
	sigs, ok := s.signers[a]
	if !ok {
		return "", fmt.Errorf("signing algorithm %q is not enabled", a)
	}
	sig, ok := sigs[typ]
	if !ok {
		return "", fmt.Errorf("unknown token type %q", typ)
	}
	return jwt.Signed(sig).Claims(claims).Serialize()
}

// Verify checks the signature and typ of one of our own tokens and decodes its claims.
// The header's alg must be the algorithm its key (found by kid) belongs to. Callers check
// iss, aud and exp.
func (s *Set) Verify(token, typ string, dest any) error {
	tok, err := jwt.ParseSigned(token, Supported)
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
	k, ok := s.byKID[h.KeyID]
	if !ok || string(k.alg) != h.Algorithm {
		return errors.New("unknown key")
	}
	return tok.Claims(k.public, dest)
}
