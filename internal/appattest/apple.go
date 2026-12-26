package appattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// App Attest, as in Apple's "Validating apps that connect to your server". An app makes a key
// in the Secure Enclave and has Apple certify it once (Attest); after that it signs with
// the key (Assert), which needs nothing from Apple.

var (
	oidAppleNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	oidAppleACL   = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 6}
	oidAppleOS    = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 7}
)

const (
	// macACL is the access policy of an attested key on a Mac with System Integrity
	// Protection and full security, the only one Apple says to trust there.
	macACL = "MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB"
	// appleOSNameTag is where the certificate names the operating system ("iphoneos"). Apple
	// doesn't document it; it is in the sample of its validation guide.
	appleOSNameTag = 1026

	rpIDHashLen   = 32
	authHeaderLen = rpIDHashLen + 1 + 4 // the hash, the flags and the counter
	credentialLen = 32
)

// How an app was distributed (apple_validation_category_01).
const (
	categoryTestFlight  = 2
	categoryDevelopment = 3
	categoryAppStore    = 4
	categoryEnterprise  = 5
	categoryDeveloperID = 6
)

// Apple checks App Attest evidence for a set of apps.
type Apple struct {
	// AppIDs are the apps: the team ID, a dot and the bundle ID.
	AppIDs []string
	// Development also takes keys and builds from Xcode.
	Development bool
	Roots       []*x509.Certificate
	Now         func() time.Time // default time.Now
}

// AppleKey is an attested key.
type AppleKey struct {
	AppID     string
	PublicKey []byte // P-256, uncompressed
}

type appleObject struct {
	Fmt     string `cbor:"fmt"`
	AttStmt struct {
		X5C [][]byte `cbor:"x5c"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

type appleAssertion struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

// Attest checks an attestation object of the key keyID, made for clientDataHash.
func (a *Apple) Attest(object, clientDataHash, keyID []byte) (*AppleKey, error) {
	var o appleObject
	if err := cbor.Unmarshal(object, &o); err != nil || o.Fmt != "apple-appattest" {
		return nil, fail("not an App Attest attestation object")
	}
	if n := len(o.AttStmt.X5C); n < 2 || n > 5 {
		return nil, fail("x5c must hold the key's certificate and its issuers")
	}
	cert, err := x509.ParseCertificate(o.AttStmt.X5C[0])
	if err != nil {
		return nil, fail("unreadable certificate")
	}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	if a.Now != nil {
		opts.CurrentTime = a.Now()
	}
	for _, r := range a.Roots {
		opts.Roots.AddCert(r)
	}
	for _, der := range o.AttStmt.X5C[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fail("unreadable issuer certificate")
		}
		opts.Intermediates.AddCert(c)
	}
	if _, err := cert.Verify(opts); err != nil {
		return nil, fail("certificate chain: %v", err)
	}
	nonce := sha256.Sum256(append(bytes.Clone(o.AuthData), clientDataHash...))
	if got, err := onlyOctets(extension(cert, oidAppleNonce)); err != nil || subtle.ConstantTimeCompare(got, nonce[:]) != 1 {
		return nil, fail("made for another challenge or key")
	}
	if err := appleDevice(cert); err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, fail("not a P-256 key")
	}
	point, err := pub.Bytes()
	if err != nil {
		return nil, fail("not a valid key")
	}
	if h := sha256.Sum256(point); !bytes.Equal(h[:], keyID) {
		return nil, fail("the key ID is another key's")
	}
	d := o.AuthData
	if len(d) < authHeaderLen+16+2+credentialLen {
		return nil, fail("authenticator data too short")
	}
	appID, err := a.app(d)
	if err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(d[rpIDHashLen+1:]) != 0 {
		return nil, fail("the key was used before it was attested")
	}
	d = d[authHeaderLen:]
	switch env := string(d[:16]); {
	case env == "appattest\x00\x00\x00\x00\x00\x00\x00":
	case env == "appattestdevelop" && a.Development:
	case env == "appattestdevelop":
		return nil, fail("a development key (apple_development is off)")
	default:
		return nil, fail("unknown environment")
	}
	if binary.BigEndian.Uint16(d[16:]) != credentialLen || !bytes.Equal(d[18:18+credentialLen], keyID) {
		return nil, fail("the credential is another key's")
	}
	// The key again (COSE), then the extensions.
	var cose cbor.RawMessage
	rest, err := cbor.UnmarshalFirst(d[18+credentialLen:], &cose)
	if err != nil {
		return nil, fail("unreadable authenticator data")
	}
	if err := a.distribution(rest); err != nil {
		return nil, err
	}
	return &AppleKey{AppID: appID, PublicKey: point}, nil
}

// Assert checks a signature over clientDataHash with an attested key, and returns its
// counter, which must be higher than the last one's (counter). The caller keeps it.
func (a *Apple) Assert(object, clientDataHash []byte, key *AppleKey, counter uint32) (uint32, error) {
	var o appleAssertion
	if err := cbor.Unmarshal(object, &o); err != nil || len(o.AuthenticatorData) < authHeaderLen {
		return 0, fail("not an App Attest assertion")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key.PublicKey)
	if err != nil {
		return 0, fail("the stored key is unreadable")
	}
	nonce := sha256.Sum256(append(bytes.Clone(o.AuthenticatorData), clientDataHash...))
	// The signature is ECDSA with SHA-256 over the nonce, which is hashed once more.
	digest := sha256.Sum256(nonce[:])
	if !ecdsa.VerifyASN1(pub, digest[:], o.Signature) {
		return 0, fail("the signature doesn't verify, or is for another challenge or key")
	}
	appID, err := a.app(o.AuthenticatorData)
	if err != nil {
		return 0, err
	}
	if appID != key.AppID {
		return 0, fail("signed by another app")
	}
	n := binary.BigEndian.Uint32(o.AuthenticatorData[rpIDHashLen+1:])
	if n <= counter {
		return 0, fail("the counter didn't go up")
	}
	return n, a.distribution(o.AuthenticatorData[authHeaderLen:])
}

// app is the configured app whose hash the authenticator data starts with.
func (a *Apple) app(authData []byte) (string, error) {
	for _, id := range a.AppIDs {
		if h := sha256.Sum256([]byte(id)); bytes.Equal(h[:], authData[:rpIDHashLen]) {
			return id, nil
		}
	}
	return "", fail("not one of the client's apps")
}

// distribution checks how the app was distributed, from the extensions that end the
// authenticator data. Older systems send none.
func (a *Apple) distribution(ext []byte) error {
	if len(ext) == 0 {
		return nil
	}
	var m struct {
		Category []byte `cbor:"apple_validation_category_01"`
	}
	if err := cbor.Unmarshal(ext, &m); err != nil {
		return fail("unreadable extensions")
	}
	if m.Category == nil {
		return nil
	}
	if len(m.Category) != 4 {
		return fail("unreadable validation category")
	}
	switch c := binary.LittleEndian.Uint32(m.Category); c {
	case categoryTestFlight, categoryAppStore, categoryEnterprise, categoryDeveloperID:
		return nil
	case categoryDevelopment:
		if a.Development {
			return nil
		}
		return fail("a development build (apple_development is off)")
	default:
		return fail("validation category %d", c)
	}
}

// appleDevice checks a Mac's security settings: elsewhere the system always enforces them.
func appleDevice(cert *x509.Certificate) error {
	fields, err := sequence(extension(cert, oidAppleOS))
	if err != nil {
		return nil // not there: only Macs that name their system have App Attest
	}
	for _, f := range fields {
		if f.Class != asn1.ClassContextSpecific || f.Tag != appleOSNameTag {
			continue
		}
		var name []byte
		if unmarshal(f.Bytes, &name) != nil {
			return fail("unreadable system name")
		}
		if string(name) == "iphoneos" {
			return nil
		}
		acl, err := onlyOctets(extension(cert, oidAppleACL))
		if err != nil || base64.StdEncoding.EncodeToString(acl) != macACL {
			return fail("a Mac without System Integrity Protection or full security")
		}
	}
	return nil
}

// onlyOctets is the octet string in SEQUENCE { [n] EXPLICIT OCTET STRING }.
func onlyOctets(ext []byte) ([]byte, error) {
	seq, err := sequence(ext)
	if err != nil {
		return nil, err
	}
	if len(seq) != 1 {
		return nil, fail("not one octet string")
	}
	var out []byte
	err = unmarshal(seq[0].Bytes, &out)
	return out, err
}
