// Package appattest checks what a phone's platform says about an app: Apple's App Attest and
// Android's hardware key attestation. Each proves that a key belongs to a genuine copy of an
// app on a genuine device, and is tied to a challenge so it can't be used again.
//
// Nothing here talks to Apple. Android's checks need Google's list of revoked keys
// (StatusList).
package appattest

import (
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
)

// Error is evidence that was refused, and why (for the operator's logs, not for the app).
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }

func fail(format string, a ...any) error { return &Error{Reason: fmt.Sprintf(format, a...)} }

var (
	//go:embed roots/apple.pem
	applePEM []byte
	// The RSA root that signs the keys devices left the factory with, and the ECDSA one that
	// signs those issued since (from February 2026). Google's third root is for ML-DSA keys,
	// which Gatehouse's DPoP keys aren't.
	//go:embed roots/android.pem
	androidPEM []byte
)

// AppleRoots are Apple's App Attest root certificates.
func AppleRoots() []*x509.Certificate { return parseRoots(applePEM) }

// AndroidRoots are Google's hardware attestation root certificates.
func AndroidRoots() []*x509.Certificate { return parseRoots(androidPEM) }

func parseRoots(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var p *pem.Block
		if p, b = pem.Decode(b); p == nil {
			return out
		}
		c, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			panic("appattest: embedded root: " + err.Error())
		}
		out = append(out, c)
	}
}

// extension is the value of a certificate's extension, or nil.
func extension(c *x509.Certificate, oid asn1.ObjectIdentifier) []byte {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return e.Value
		}
	}
	return nil
}

// elements are the DER elements in b, one after the other.
func elements(b []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for len(b) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(b, &v)
		if err != nil {
			return nil, err
		}
		out, b = append(out, v), rest
	}
	return out, nil
}

// sequence are the elements of the one DER SEQUENCE (or SET) in b.
func sequence(b []byte) ([]asn1.RawValue, error) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 || v.Class != asn1.ClassUniversal || !v.IsCompound || (v.Tag != asn1.TagSequence && v.Tag != asn1.TagSet) {
		return nil, errors.New("not one sequence")
	}
	return elements(v.Bytes)
}

// unmarshal decodes b, all of it, into v.
func unmarshal(b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err == nil && len(rest) > 0 {
		err = errors.New("trailing data")
	}
	return err
}
