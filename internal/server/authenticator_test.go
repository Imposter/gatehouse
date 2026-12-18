package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softAuthenticator is a minimal WebAuthn authenticator for tests: one ES256 resident
// credential, "none" attestation, user presence and verification always asserted.
type softAuthenticator struct {
	t      *testing.T
	origin string
	rpID   string
	key    *ecdsa.PrivateKey
	credID []byte
	user   []byte
	count  uint32
}

func newSoftAuthenticator(t *testing.T, origin, rpID string) *softAuthenticator {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id)
	return &softAuthenticator{t: t, origin: origin, rpID: rpID, key: k, credID: id}
}

var b64u = base64.RawURLEncoding

// clientData is the CollectedClientData the browser signs (WebAuthn §5.8.1).
type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (a *softAuthenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(clientData{Type: typ, Challenge: challenge, Origin: a.origin})
	return b
}

// credentialOptions is the part of the options for navigator.credentials.create() or get()
// the authenticator reads.
type credentialOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

// publicKeyCredential is the browser's answer: a registration (attestation) or a sign-in
// (assertion) response.
type publicKeyCredential struct {
	ID                      string   `json:"id"`
	RawID                   string   `json:"rawId"`
	Type                    string   `json:"type"`
	Response                any      `json:"response"`
	ClientExtensionResults  struct{} `json:"clientExtensionResults"`
	AuthenticatorAttachment string   `json:"authenticatorAttachment"`
}

type attestationResponse struct {
	ClientDataJSON    string   `json:"clientDataJSON"`
	AttestationObject string   `json:"attestationObject"`
	Transports        []string `json:"transports"`
}

type assertionResponse struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle"`
}

// attestationObject is the CBOR attestation object, with "none" attestation.
type attestationObject struct {
	Fmt      string   `cbor:"fmt"`
	AttStmt  struct{} `cbor:"attStmt"`
	AuthData []byte   `cbor:"authData"`
}

func (a *softAuthenticator) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	flags := byte(0x01 | 0x04) // UP, UV
	if attested {
		flags |= 0x40 // AT
	}
	a.count++
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.credID)))
		out = append(out, a.credID...)
		pad := func(b []byte) []byte { return append(make([]byte, 32-len(b)), b...) }
		// A COSE_Key (RFC 9052 §7): a map with integer labels. kty EC2, alg ES256, crv P-256.
		cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pad(a.key.X.Bytes()), -3: pad(a.key.Y.Bytes())})
		out = append(out, cose...)
	}
	return out
}

// create answers navigator.credentials.create() options with a registration response.
func (a *softAuthenticator) create(options reply) json.RawMessage {
	pk := as[credentialOptions](options).PublicKey
	a.user, _ = b64u.DecodeString(pk.User.ID)
	att, _ := cbor.Marshal(attestationObject{Fmt: "none", AuthData: a.authData(true)})
	resp, _ := json.Marshal(publicKeyCredential{
		ID: b64u.EncodeToString(a.credID), RawID: b64u.EncodeToString(a.credID), Type: "public-key",
		Response: attestationResponse{
			ClientDataJSON:    b64u.EncodeToString(a.clientData("webauthn.create", pk.Challenge)),
			AttestationObject: b64u.EncodeToString(att),
			Transports:        []string{"internal"},
		},
		AuthenticatorAttachment: "platform",
	})
	return resp
}

// get answers navigator.credentials.get() options with an assertion.
func (a *softAuthenticator) get(options reply) json.RawMessage {
	cd := a.clientData("webauthn.get", as[credentialOptions](options).PublicKey.Challenge)
	ad := a.authData(false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	resp, _ := json.Marshal(publicKeyCredential{
		ID: b64u.EncodeToString(a.credID), RawID: b64u.EncodeToString(a.credID), Type: "public-key",
		Response: assertionResponse{
			ClientDataJSON:    b64u.EncodeToString(cd),
			AuthenticatorData: b64u.EncodeToString(ad),
			Signature:         b64u.EncodeToString(sig),
			UserHandle:        b64u.EncodeToString(a.user),
		},
		AuthenticatorAttachment: "platform",
	})
	return resp
}
