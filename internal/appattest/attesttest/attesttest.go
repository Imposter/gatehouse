// Package attesttest makes app attestation evidence for tests: what an iPhone or an Android
// device would send, from certificate authorities of its own.
package attesttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// NewKey is a P-256 key.
func NewKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	return k
}

type authority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// serial numbers the certificates, across tests that run at once.
var serial atomic.Int64

func issue(t testing.TB, parent *authority, pub crypto.PublicKey, key crypto.Signer, edit func(*x509.Certificate)) *authority {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1000 + serial.Add(1)), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if edit != nil {
		edit(tpl)
	}
	signer, by := key, tpl
	if parent != nil {
		signer, by = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, by, pub, signer)
	check(t, err)
	c, err := x509.ParseCertificate(der)
	check(t, err)
	return &authority{c, key}
}

func leaf(exts ...pkix.Extension) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		c.IsCA, c.KeyUsage, c.ExtraExtensions = false, x509.KeyUsageDigitalSignature, exts
	}
}

func explicit(t testing.TB, tag int, inner any) asn1.RawValue {
	t.Helper()
	b, err := asn1.Marshal(inner)
	check(t, err)
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: b}
}

func seq(t testing.TB, tag int, vals ...asn1.RawValue) asn1.RawValue {
	t.Helper()
	var body []byte
	for _, v := range vals {
		b, err := asn1.Marshal(v)
		check(t, err)
		body = append(body, b...)
	}
	return asn1.RawValue{Tag: tag, IsCompound: true, Bytes: body}
}

func der(t testing.TB, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	check(t, err)
	return b
}

func raw(t testing.TB, v any) asn1.RawValue {
	t.Helper()
	return asn1.RawValue{FullBytes: der(t, v)}
}

// ---- Apple ------------------------------------------------------------------------------------

// Apple stands in for Apple's App Attest service.
type Apple struct {
	t        testing.TB
	root, ca *authority
}

func NewApple(t testing.TB) *Apple {
	rk, ck := NewKey(t), NewKey(t)
	root := issue(t, nil, &rk.PublicKey, rk, nil)
	return &Apple{t, root, issue(t, root, &ck.PublicKey, ck, nil)}
}

func (a *Apple) Roots() []*x509.Certificate { return []*x509.Certificate{a.root.cert} }

// AppleApp is an app on a device, with a key in its Secure Enclave. Its fields are what a test
// changes to make evidence that must be refused.
type AppleApp struct {
	a           *Apple
	AppID       string
	Key         *ecdsa.PrivateKey
	Counter     uint32
	Environment string // appattest or appattestdevelop
	Category    uint32 // how the app was distributed; 0 sends no extensions
	OS          string // "" names none
	ACL         []byte
}

func (a *Apple) App(appID string) *AppleApp {
	return &AppleApp{a: a, AppID: appID, Key: NewKey(a.t), Environment: "appattest", Category: 4, OS: "iphoneos"}
}

func (p *AppleApp) KeyID() []byte {
	b, err := p.Key.PublicKey.Bytes()
	check(p.a.t, err)
	h := sha256.Sum256(b)
	return h[:]
}

func (p *AppleApp) header() []byte {
	h := sha256.Sum256([]byte(p.AppID))
	return binary.BigEndian.AppendUint32(append(h[:], 0x40), p.Counter)
}

func (p *AppleApp) extensions() []byte {
	if p.Category == 0 {
		return nil
	}
	b, err := cbor.Marshal(map[string]any{
		"apple_validation_category_01": binary.LittleEndian.AppendUint32(nil, p.Category),
		"apple_bundle_version_01":      "1.0",
	})
	check(p.a.t, err)
	return b
}

// Attest is DCAppAttestService.attestKey.
func (p *AppleApp) Attest(clientDataHash []byte) []byte {
	t := p.a.t
	t.Helper()
	pub, err := p.Key.PublicKey.Bytes()
	check(t, err)
	env := make([]byte, 16)
	copy(env, p.Environment)
	data := append(p.header(), env...)
	data = binary.BigEndian.AppendUint16(data, 32)
	data = append(data, p.KeyID()...)
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	check(t, err)
	data = append(append(data, cose...), p.extensions()...)
	nonce := sha256.Sum256(append(append([]byte{}, data...), clientDataHash...))
	oid := func(n int) asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, n} }
	exts := []pkix.Extension{{Id: oid(2), Value: der(t, seq(t, asn1.TagSequence, explicit(t, 1, nonce[:])))}}
	if p.OS != "" {
		exts = append(exts, pkix.Extension{Id: oid(7), Value: der(t, seq(t, asn1.TagSequence, explicit(t, 1400, []byte("27.0")), explicit(t, 1026, []byte(p.OS))))})
	}
	if p.ACL != nil {
		exts = append(exts, pkix.Extension{Id: oid(6), Value: der(t, seq(t, asn1.TagSequence, explicit(t, 7, p.ACL)))})
	}
	cert := issue(t, p.a.ca, &p.Key.PublicKey, nil, leaf(exts...))
	out, err := cbor.Marshal(map[string]any{
		"fmt":      "apple-appattest",
		"attStmt":  map[string]any{"x5c": [][]byte{cert.cert.Raw, p.a.ca.cert.Raw}, "receipt": []byte("receipt")},
		"authData": data,
	})
	check(t, err)
	return out
}

// Assert is DCAppAttestService.generateAssertion.
func (p *AppleApp) Assert(clientDataHash []byte) []byte {
	t := p.a.t
	t.Helper()
	p.Counter++
	data := append(p.header(), p.extensions()...)
	nonce := sha256.Sum256(append(append([]byte{}, data...), clientDataHash...))
	digest := sha256.Sum256(nonce[:])
	sig, err := ecdsa.SignASN1(rand.Reader, p.Key, digest[:])
	check(t, err)
	out, err := cbor.Marshal(map[string][]byte{"signature": sig, "authenticatorData": data})
	check(t, err)
	return out
}

// ---- Android ----------------------------------------------------------------------------------

// Android stands in for Google and the makers of devices.
type Android struct {
	t             testing.TB
	Factory, Root *authority // the RSA root of factory keys, and the ECDSA one of provisioned keys
}

func NewAndroid(t testing.TB) *Android {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	ek := NewKey(t)
	return &Android{t, issue(t, nil, &rk.PublicKey, rk, nil), issue(t, nil, &ek.PublicKey, ek, nil)}
}

func (a *Android) Roots() []*x509.Certificate {
	return []*x509.Certificate{a.Factory.cert, a.Root.cert}
}

// AndroidDevice is a device with secure hardware, running one app. Its fields are what a test
// changes to make evidence that must be refused.
type AndroidDevice struct {
	a            *Android
	batch        *authority
	root         *authority
	Packages     []string
	Certificates []string // SHA-256, hex
	Security     int      // 1: a trusted execution environment
	Locked       bool
	BootState    int
	Purposes     []int
	Origin       int
	AllApps      bool
}

// Device is one with an attestation key provisioned over the air. expired makes that key's
// certificate a past one.
func (a *Android) Device(pkg, cert string, expired bool) *AndroidDevice {
	return a.device(a.Root, pkg, cert, expired, "")
}

// FactoryDevice is one with an attestation key from the factory.
func (a *Android) FactoryDevice(pkg, cert string, expired bool) *AndroidDevice {
	return a.device(a.Factory, pkg, cert, expired, "f92009e853b6b045")
}

// EarlyDevice is one whose attestation key was provisioned over the air when the RSA root
// still signed those, before their certificates said so.
func (a *Android) EarlyDevice(pkg, cert string, expired bool) *AndroidDevice {
	return a.device(a.Factory, pkg, cert, expired, "")
}

func (a *Android) device(root *authority, pkg, cert string, expired bool, serialNumber string) *AndroidDevice {
	k := NewKey(a.t)
	batch := issue(a.t, root, &k.PublicKey, k, func(c *x509.Certificate) {
		c.Subject.SerialNumber = serialNumber
		if expired {
			c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
		}
	})
	return &AndroidDevice{a: a, batch: batch, root: root, Packages: []string{pkg}, Certificates: []string{cert}, Security: 1, Locked: true, Purposes: []int{2}}
}

// BatchSerial is the serial number of the device's attestation key, as Google lists it.
func (d *AndroidDevice) BatchSerial() string { return d.batch.cert.SerialNumber.Text(16) }

func (d *AndroidDevice) attestation(challenge []byte) pkix.Extension {
	t := d.a.t
	var infos, digests, purposes []asn1.RawValue
	for _, p := range d.Packages {
		infos = append(infos, seq(t, asn1.TagSequence, raw(t, []byte(p)), raw(t, 1)))
	}
	for _, c := range d.Certificates {
		b, err := hex.DecodeString(c)
		check(t, err)
		digests = append(digests, raw(t, b))
	}
	for _, p := range d.Purposes {
		purposes = append(purposes, raw(t, p))
	}
	appID := der(t, seq(t, asn1.TagSequence, seq(t, asn1.TagSet, infos...), seq(t, asn1.TagSet, digests...)))
	software := []asn1.RawValue{explicit(t, 701, 1), explicit(t, 709, appID)}
	if d.AllApps {
		software = append([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 600, IsCompound: true, Bytes: der(t, asn1.NullRawValue)}}, software...)
	}
	boot := seq(t, asn1.TagSequence, raw(t, make([]byte, 32)), raw(t, d.Locked), raw(t, asn1.Enumerated(d.BootState)), raw(t, make([]byte, 32)))
	hardware := []asn1.RawValue{
		explicit(t, 1, seq(t, asn1.TagSet, purposes...)), explicit(t, 2, 3), explicit(t, 702, d.Origin), explicit(t, 704, boot), explicit(t, 705, 150000),
	}
	sec := raw(t, asn1.Enumerated(d.Security))
	return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}, Value: der(t, seq(t, asn1.TagSequence,
		raw(t, 300), sec, raw(t, 300), sec, raw(t, challenge), raw(t, []byte{}), seq(t, asn1.TagSequence, software...), seq(t, asn1.TagSequence, hardware...)))}
}

// Attest is the certificate chain of a key made with setAttestationChallenge.
func (d *AndroidDevice) Attest(key *ecdsa.PublicKey, challenge []byte) [][]byte {
	d.a.t.Helper()
	c := issue(d.a.t, d.batch, key, nil, leaf(d.attestation(challenge)))
	return [][]byte{c.cert.Raw, d.batch.cert.Raw, d.root.cert.Raw}
}

// Extend is the chain an attacker makes who owns a genuinely attested key: a certificate for
// another key below it, with an attestation of their own invention.
func (d *AndroidDevice) Extend(forged *AndroidDevice, own *ecdsa.PrivateKey, victimKey *ecdsa.PublicKey, challenge []byte) [][]byte {
	t := d.a.t
	t.Helper()
	real := issue(t, d.batch, &own.PublicKey, own, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{d.attestation(challenge)}
	})
	fake := issue(t, real, victimKey, nil, leaf(forged.attestation(challenge)))
	return [][]byte{fake.cert.Raw, real.cert.Raw, d.batch.cert.Raw, d.root.cert.Raw}
}

// HugeIssuer is a certificate anyone could make up, for an RSA key far larger than any real one.
func HugeIssuer(t testing.TB) []byte {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), 100_000)
	k := NewKey(t)
	return issue(t, nil, &rsa.PublicKey{N: n.Add(n, big.NewInt(1)), E: 1<<31 - 1}, k, nil).cert.Raw
}
