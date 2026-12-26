package appattest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"slices"
	"time"
)

// Android's hardware key attestation, as in "Verify hardware-backed key pairs with key
// attestation" (developer.android.com) and the schema at source.android.com: the secure
// hardware certifies a key it made, with the app that made it and the state the device
// booted in, in a chain that ends at Google's root.

var (
	oidAndroidKey          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}
	oidAndroidProvisioning = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 30}
)

// AuthorizationList tags, and the values asked of them.
const (
	tagPurpose         = 1
	tagAllApplications = 600
	tagOrigin          = 702
	tagRootOfTrust     = 704
	tagApplicationID   = 709

	purposeSign         = 2
	originGenerated     = 0
	securityTEE         = 1
	securityStrongBox   = 2
	bootVerified        = 0
	maxAndroidChain     = 10
	provisioningCAsSkew = 5 * time.Minute
)

// Android checks key attestations for a set of apps.
type Android struct {
	// Packages are the apps' package names, Certificates the SHA-256 (lower-case hex) of
	// their signing certificates.
	Packages, Certificates []string
	Roots                  []*x509.Certificate
	// Revoked reports whether Google revoked any of these certificates (serial numbers in
	// lower-case hex).
	Revoked func(ctx context.Context, serials []string) (bool, error)
	Now     func() time.Time // default time.Now
}

// AndroidKey is an attested key.
type AndroidKey struct {
	Package   string
	PublicKey crypto.PublicKey
	// Certificates are the app's signing certificates (SHA-256, lower-case hex).
	Certificates []string
	// Serials are its chain's, to ask later whether any was revoked since.
	Serials []string
}

type keyDescription struct {
	AttestationVersion  int
	AttestationSecurity asn1.Enumerated
	KeyMintVersion      int
	KeyMintSecurity     asn1.Enumerated
	Challenge           []byte
	UniqueID            []byte
	Software, Hardware  asn1.RawValue
}

// Attest checks the certificate chain (DER, the key's own first) of a key made for challenge.
// An error that isn't an *Error is the revocation list's: nothing was decided.
func (a *Android) Attest(ctx context.Context, chain [][]byte, challenge []byte) (*AndroidKey, error) {
	if len(chain) < 2 || len(chain) > maxAndroidChain {
		return nil, fail("send the key's whole certificate chain")
	}
	certs := make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fail("certificate %d is unreadable", i)
		}
		certs[i] = c
	}
	// The certificate nearest the root with the attestation is the hardware's. Anyone with
	// an attested key can sign more certificates below it, with any attestation they like.
	at := -1
	for i, c := range slices.Backward(certs) {
		if extension(c, oidAndroidKey) != nil {
			at = i
			break
		}
	}
	if at < 0 {
		return nil, fail("no key attestation in the chain (made without hardware support?)")
	}
	if err := a.verifyChain(certs[at:]); err != nil {
		return nil, err
	}
	pkg, signers, err := a.checkKey(extension(certs[at], oidAndroidKey), challenge)
	if err != nil {
		return nil, err
	}
	out := &AndroidKey{Package: pkg, Certificates: signers, PublicKey: certs[at].PublicKey}
	for _, c := range certs[at:] {
		out.Serials = append(out.Serials, c.SerialNumber.Text(16))
	}
	revoked, err := a.Revoked(ctx, out.Serials)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, fail("Google revoked the device's attestation key")
	}
	return out, nil
}

// verifyChain checks each certificate's signature up to one of the roots, and their validity.
func (a *Android) verifyChain(certs []*x509.Certificate) error {
	last := certs[len(certs)-1]
	var root *x509.Certificate
	for _, r := range a.Roots {
		// The chain ends with the root, perhaps an earlier certificate of the same key, or
		// with one it signed.
		if bytes.Equal(last.RawSubjectPublicKeyInfo, r.RawSubjectPublicKeyInfo) {
			root, certs = r, certs[:len(certs)-1]
			break
		}
		if last.CheckSignatureFrom(r) == nil {
			root = r
			break
		}
	}
	if root == nil {
		return fail("the chain doesn't end at Google's root")
	}
	if len(certs) == 0 {
		return fail("send the key's whole certificate chain")
	}
	// From the root down, so that only keys already vouched for are used: a made-up issuer
	// could have a key so large that one check takes a second.
	issuer := root
	for _, c := range slices.Backward(certs) {
		if err := c.CheckSignatureFrom(issuer); err != nil {
			return fail("certificate chain: %v", err)
		}
		issuer = c
	}
	// Keys from the factory stay good after their certificates expire, as Google says: only
	// revocation ends them. Those provisioned since are short-lived on purpose. As in Google's
	// own verifier, a factory key's chain is one whose certificate below the root is named by
	// a serial number; the rest must be current. The attested key's own dates come from the
	// device's clock and say nothing; the challenge says it is fresh.
	factory := isRSA(root) && certs[len(certs)-1].Subject.SerialNumber != "" &&
		!slices.ContainsFunc(certs, func(c *x509.Certificate) bool { return extension(c, oidAndroidProvisioning) != nil })
	if factory {
		return nil
	}
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	for _, c := range certs[1:] {
		if now.Add(provisioningCAsSkew).Before(c.NotBefore) || now.Add(-provisioningCAsSkew).After(c.NotAfter) {
			return fail("the device's attestation certificate has expired")
		}
	}
	return nil
}

func isRSA(c *x509.Certificate) bool { return c.PublicKeyAlgorithm == x509.RSA }

// checkKey checks the attestation itself and returns the app's package and signing certificates.
func (a *Android) checkKey(ext, challenge []byte) (string, []string, error) {
	var k keyDescription
	if err := unmarshal(ext, &k); err != nil {
		return "", nil, fail("unreadable key attestation")
	}
	hardware := func(l asn1.Enumerated) bool { return l == securityTEE || l == securityStrongBox }
	if !hardware(k.AttestationSecurity) || !hardware(k.KeyMintSecurity) {
		return "", nil, fail("the key isn't in secure hardware")
	}
	if subtle.ConstantTimeCompare(k.Challenge, challenge) != 1 {
		return "", nil, fail("made for another challenge")
	}
	sw, err1 := authorizations(k.Software)
	hw, err2 := authorizations(k.Hardware)
	if err1 != nil || err2 != nil {
		return "", nil, fail("unreadable key attestation")
	}
	if sw[tagAllApplications] != nil || hw[tagAllApplications] != nil {
		return "", nil, fail("any app can use the key")
	}
	// Only what the hardware enforces counts, except the app, which Android itself names
	// (and a verified boot vouches for Android).
	var purposes []int
	if hw[tagPurpose] == nil || unmarshalSet(hw[tagPurpose], &purposes) != nil || !slices.Equal(purposes, []int{purposeSign}) {
		return "", nil, fail("not a signing key")
	}
	origin := -1
	if hw[tagOrigin] == nil || unmarshal(hw[tagOrigin], &origin) != nil || origin != originGenerated {
		return "", nil, fail("the key wasn't made in the hardware")
	}
	if err := verifiedBoot(hw[tagRootOfTrust]); err != nil {
		return "", nil, err
	}
	return a.app(sw[tagApplicationID])
}

// authorizations are an AuthorizationList's values (what is inside each explicit tag).
func authorizations(list asn1.RawValue) (map[int][]byte, error) {
	fields, err := sequence(list.FullBytes)
	if err != nil {
		return nil, err
	}
	out := map[int][]byte{}
	for _, f := range fields {
		if f.Class != asn1.ClassContextSpecific || out[f.Tag] != nil {
			return nil, fail("unexpected element")
		}
		out[f.Tag] = f.Bytes
	}
	return out, nil
}

func unmarshalSet(b []byte, out *[]int) error {
	vals, err := sequence(b)
	if err != nil {
		return err
	}
	for _, v := range vals {
		var n int
		if err := unmarshal(v.FullBytes, &n); err != nil {
			return err
		}
		*out = append(*out, n)
	}
	return nil
}

// verifiedBoot checks that the device runs its maker's system with a locked bootloader: on
// any other, the system could lie about which app asked.
func verifiedBoot(b []byte) error {
	f, err := sequence(b)
	if err != nil || len(f) < 3 {
		return fail("no verified boot state")
	}
	var locked bool
	var state asn1.Enumerated
	if unmarshal(f[1].FullBytes, &locked) != nil || unmarshal(f[2].FullBytes, &state) != nil {
		return fail("unreadable verified boot state")
	}
	if !locked || state != bootVerified {
		return fail("the bootloader is unlocked, or the system isn't the device maker's")
	}
	return nil
}

// app checks the attestation's application ID: one package, one of ours, signed with nothing
// but our certificates.
func (a *Android) app(b []byte) (string, []string, error) {
	var der []byte
	if b == nil || unmarshal(b, &der) != nil {
		return "", nil, fail("no app in the attestation")
	}
	id, err := sequence(der)
	if err != nil || len(id) != 2 {
		return "", nil, fail("unreadable app in the attestation")
	}
	infos, err1 := sequence(id[0].FullBytes)
	digests, err2 := sequence(id[1].FullBytes)
	if err1 != nil || err2 != nil || len(infos) == 0 || len(digests) == 0 {
		return "", nil, fail("unreadable app in the attestation")
	}
	pkg := ""
	for _, info := range infos { // (more than one when apps share a user ID)
		f, err := sequence(info.FullBytes)
		var name []byte
		if err != nil || len(f) < 1 || unmarshal(f[0].FullBytes, &name) != nil {
			return "", nil, fail("unreadable app in the attestation")
		}
		if !slices.Contains(a.Packages, string(name)) {
			return "", nil, fail("not one of the client's apps")
		}
		pkg = string(name)
	}
	var signers []string
	for _, d := range digests {
		var sum []byte
		if unmarshal(d.FullBytes, &sum) != nil || !slices.Contains(a.Certificates, hex.EncodeToString(sum)) {
			return "", nil, fail("signed with another certificate")
		}
		signers = append(signers, hex.EncodeToString(sum))
	}
	return pkg, signers, nil
}
