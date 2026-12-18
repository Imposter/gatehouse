package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

// Client keys: the public keys a client registers (jwks or jwks_uri) to authenticate with
// signed JWTs (private_key_jwt) or a self-signed TLS certificate. Only asymmetric public
// signing keys are accepted.

// MaxClientKeys is the most keys a client's key set may hold.
const MaxClientKeys = 20

// ParseClientJWKS reads a JWK Set of a client's public keys. It refuses private or symmetric
// keys, weak RSA keys and keys whose alg is not an asymmetric signature algorithm. Keys
// meant for encryption (use "enc") are dropped.
func ParseClientJWKS(raw []byte) (*jose.JSONWebKeySet, error) {
	// The private and symmetric key members, present (even as null) or not.
	type secretMembers struct {
		D  json.RawMessage `json:"d"`
		P  json.RawMessage `json:"p"`
		Q  json.RawMessage `json:"q"`
		DP json.RawMessage `json:"dp"`
		DQ json.RawMessage `json:"dq"`
		QI json.RawMessage `json:"qi"`
		K  json.RawMessage `json:"k"`
	}
	var probe struct {
		Keys []secretMembers `json:"keys"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, errors.New("not a JWK Set")
	}
	for _, k := range probe.Keys {
		// A private key in a published set means its owner made a mistake; never use it.
		if k.D != nil || k.P != nil || k.Q != nil || k.DP != nil || k.DQ != nil || k.QI != nil || k.K != nil {
			return nil, errors.New("the key set contains a private or symmetric key")
		}
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("invalid JWK Set: %w", err)
	}
	out := &jose.JSONWebKeySet{}
	for _, k := range set.Keys {
		if k.Use == "enc" {
			continue
		}
		if err := CheckClientKey(k); err != nil {
			if k.KeyID != "" {
				return nil, fmt.Errorf("key %q: %w", k.KeyID, err)
			}
			return nil, err
		}
		out.Keys = append(out.Keys, k)
	}
	if len(out.Keys) == 0 {
		return nil, errors.New("the key set has no signing keys")
	}
	if len(out.Keys) > MaxClientKeys {
		return nil, fmt.Errorf("the key set has more than %d keys", MaxClientKeys)
	}
	return out, nil
}

// CheckClientKey checks one public key of a client.
func CheckClientKey(k jose.JSONWebKey) error {
	if !k.Valid() || !k.IsPublic() {
		return errors.New("not a valid public key")
	}
	switch pub := k.Key.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return errors.New("RSA keys must be at least 2048 bits")
		}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return errors.New("unsupported key type")
	}
	if k.Algorithm != "" {
		alg, err := ParseAlg(k.Algorithm)
		if err != nil || string(alg) != k.Algorithm {
			return fmt.Errorf("alg %q is not an asymmetric signature algorithm", k.Algorithm)
		}
		if err := checkKeyAlg(k.Key, alg); err != nil {
			return err
		}
	}
	return nil
}

// KeyFits reports whether a client key can verify a signature made with alg: the key's
// type (and curve) suits alg, and the key's own alg, if it has one, is alg.
func KeyFits(k jose.JSONWebKey, alg string) bool {
	a, err := ParseAlg(alg)
	if err != nil || string(a) != alg {
		return false
	}
	if k.Algorithm != "" && k.Algorithm != alg {
		return false
	}
	return checkKeyAlg(k.Key, a) == nil
}

// SameKey reports whether a JWK holds the given public key (compared by RFC 7638
// thumbprint).
func SameKey(k jose.JSONWebKey, pub crypto.PublicKey) bool {
	a, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return false
	}
	b, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return false
	}
	return string(a) == string(b)
}

// AssertionAlgorithms lists the algorithms accepted for client assertions: every
// asymmetric one.
func AssertionAlgorithms() []string {
	out := make([]string, len(Supported))
	for i, a := range Supported {
		out[i] = string(a)
	}
	return out
}

// IsAsymmetric reports whether alg names an asymmetric JOSE signature algorithm.
func IsAsymmetric(alg string) bool {
	a, err := ParseAlg(alg)
	return err == nil && string(a) == alg && !strings.HasPrefix(alg, "HS")
}
