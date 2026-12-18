package keys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// CertKey is a private key with its X.509 certificate, as SAML publishes keys: an XML
// signature names (and metadata carries) the certificate. Gatehouse never relies on the
// certificate's issuer or validity, only on its public key.
type CertKey struct {
	Signer crypto.Signer
	Cert   *x509.Certificate
	// Previous are retired certificates still published (metadata), or retired keys still
	// tried for decryption (PreviousKeys).
	Previous     []*x509.Certificate
	PreviousKeys []*rsa.PrivateKey
}

// RSA returns the key as an RSA key, for XML encryption, or nil.
func (k *CertKey) RSA() *rsa.PrivateKey {
	r, _ := k.Signer.(*rsa.PrivateKey)
	return r
}

// LoadCertKey reads a key (PEM) and its certificate (PEM). When neither file exists and
// generate is set, it makes a key of kind ("rsa": RSA-3072, "ecdsa": P-256) and a
// self-signed certificate for name, valid for 20 years, and writes them (mode 0600 for the
// key). A key whose certificate doesn't match is refused.
func LoadCertKey(keyPath, certPath, kind, name string, generate bool) (*CertKey, error) {
	rawKey, kerr := os.ReadFile(keyPath)
	rawCert, cerr := os.ReadFile(certPath)
	if generate && errors.Is(kerr, os.ErrNotExist) && errors.Is(cerr, os.ErrNotExist) {
		var err error
		if rawKey, rawCert, err = newCertKey(kind, name); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			return nil, err
		}
		if err := writeNew(keyPath, rawKey, 0o600); err != nil {
			return nil, err
		}
		if err := writeNew(certPath, rawCert, 0o644); err != nil {
			return nil, err
		}
	} else if kerr != nil {
		return nil, kerr
	} else if cerr != nil {
		return nil, cerr
	}
	priv, err := parsePrivate(rawKey)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyPath, err)
	}
	cert, err := ParseCertificatePEM(rawCert)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certPath, err)
	}
	if !samePublic(priv.Public(), cert.PublicKey) {
		return nil, fmt.Errorf("%s is not the certificate of %s", certPath, keyPath)
	}
	switch priv.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
	default:
		return nil, fmt.Errorf("%s: SAML keys are RSA or ECDSA", keyPath)
	}
	return &CertKey{Signer: priv, Cert: cert}, nil
}

// LoadCertificates reads PEM certificates (one per file).
func LoadCertificates(paths []string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		c, err := ParseCertificatePEM(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// LoadRSAKeys reads RSA private keys (PEM), for decryption only.
func LoadRSAKeys(paths []string) ([]*rsa.PrivateKey, error) {
	var out []*rsa.PrivateKey
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		k, err := parsePrivate(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		r, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s: not an RSA key", p)
		}
		out = append(out, r)
	}
	return out, nil
}

// ParseCertificatePEM parses the first CERTIFICATE block of raw.
func ParseCertificatePEM(raw []byte) (*x509.Certificate, error) {
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return nil, errors.New("no CERTIFICATE PEM block")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

func newCertKey(kind, name string) (keyPEM, certPEM []byte, err error) {
	var priv crypto.Signer
	switch kind {
	case "", "rsa":
		priv, err = rsa.GenerateKey(rand.Reader, rsaBits)
	case "ecdsa":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, nil, fmt.Errorf("unknown key type %q", kind)
	}
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func samePublic(a, b crypto.PublicKey) bool {
	da, err1 := x509.MarshalPKIXPublicKey(a)
	db, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(da, db)
}
