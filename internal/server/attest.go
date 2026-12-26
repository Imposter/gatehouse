package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/appattest"
	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/dpop"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// App attestation (clients[].attestation): proof that in-app sign-in is used by a genuine copy
// of the client's app.
//
// What the app shows is standard: a client attestation, a short-lived JWT that says "this key
// belongs to a genuine instance of this client", with a DPoP proof from that key (OAuth 2.0
// Attestation-Based Client Authentication, draft-ietf-oauth-attestation-based-client-auth-12,
// as an additional security signal, §7.6, in its DPoP combined mode, §5.2).
//
// Who makes it (the draft's client attester) is either a service of the operator's own, whose
// keys are configured, or Gatehouse itself: the app sends the platform's evidence (App Attest,
// or Android key attestation) to /attestation, for a challenge from /attestation-challenge.
// No standard says how evidence travels, so that request is Gatehouse's own
// (docs/in-app-sign-in.md).

const (
	attestationHeader    = "OAuth-Client-Attestation"
	attestationPoPHeader = "OAuth-Client-Attestation-PoP"
	// attestationChallengeHeader hands out a challenge with an answer that asks for one (§6.1).
	attestationChallengeHeader = "OAuth-Client-Attestation-Challenge"

	attestationPath          = "/attestation"
	attestationChallengePath = "/attestation-challenge"

	// attestationTTL is how long Gatehouse's own client attestations last: how soon a key
	// Google revoked, or an app that was changed, stops working.
	attestationTTL = time.Hour
	// attesterMaxAge is how old one from the operator's attester may be, whatever it says.
	attesterMaxAge    = 24 * time.Hour
	attestationLeeway = 30 * time.Second
	maxAttestationLen = 8 << 10

	attestationChallengeTTL = 5 * time.Minute
)

// What an in-app sign-in's app proved (AuthParams.Attestation).
const (
	attestationVerified = "verified"
	attestationMissing  = "missing"
	attestationInvalid  = "invalid"
)

// Platforms whose evidence /attestation takes.
const (
	platformApple   = "apple"
	platformAndroid = "android"
)

// attestationError is why a request's client attestation wasn't accepted: an error code of
// the draft (§7.4), and for one that wasn't sent, missing.
type attestationError struct {
	code, desc string
	missing    bool
}

const (
	errInvalidAttestation = "invalid_client_attestation"
	errFreshAttestation   = "use_fresh_attestation"
)

func badAttestation(desc string) *attestationError {
	return &attestationError{code: errInvalidAttestation, desc: desc}
}

func (e *attestationError) write(w http.ResponseWriter) {
	writeOAuthError(w, http.StatusBadRequest, e.code, e.desc)
}

// clientAttestationClaims are a client attestation's (draft §4).
type clientAttestationClaims struct {
	Issuer   string `json:"iss,omitempty"`
	Subject  string `json:"sub"`
	IssuedAt int64  `json:"iat"`
	Expiry   int64  `json:"exp"`
	Cnf      struct {
		JWK jose.JSONWebKey `json:"jwk"`
	} `json:"cnf"`
}

// checkAttestation checks the request's client attestation for cl: signed by Gatehouse or the
// client's attester, current, and for the key (jkt) of the request's DPoP proof, which the
// caller has checked.
func (s *Server) checkAttestation(r *http.Request, cl *client, jkt string) *attestationError {
	if r.Header.Get(attestationPoPHeader) != "" {
		return badAttestation("prove the key with DPoP alone (dpop_combined): " + attestationPoPHeader + " is not supported")
	}
	vals := r.Header.Values(attestationHeader)
	if len(vals) == 0 {
		return &attestationError{code: errInvalidAttestation, desc: "a client attestation is required (" + attestationHeader + ")", missing: true}
	}
	// A structured field: one token, without parameters.
	raw := strings.Trim(vals[0], " ")
	if len(vals) > 1 || raw == "" || len(raw) > maxAttestationLen || strings.ContainsAny(raw, " \t,;\"") {
		return badAttestation("send one " + attestationHeader + " header holding the JWT")
	}
	c, err := s.openAttestation(r.Context(), cl.Attestation, raw)
	if err != nil {
		s.log.Info("client attestation refused", "client_id", cl.ID, "reason", err.Error())
		return badAttestation("the client attestation is not one from a trusted attester")
	}
	if c.Subject != cl.ID {
		return badAttestation("the client attestation is for another client")
	}
	now := time.Now()
	issued, expires := time.Unix(c.IssuedAt, 0), time.Unix(c.Expiry, 0)
	if c.IssuedAt == 0 || c.Expiry == 0 || issued.After(now.Add(attestationLeeway)) {
		return badAttestation("the client attestation needs iat and exp, and an iat that isn't in the future")
	}
	if now.After(expires.Add(attestationLeeway)) || now.Sub(issued) > attesterMaxAge {
		return &attestationError{code: errFreshAttestation, desc: "the client attestation has expired: get a new one"}
	}
	if !c.Cnf.JWK.IsPublic() {
		return badAttestation("cnf must hold a public key")
	}
	if got, err := dpop.Thumbprint(c.Cnf.JWK); err != nil || jkt == "" || got != jkt {
		return badAttestation("the client attestation is for another key than the DPoP proof's")
	}
	return nil
}

// openAttestation checks who signed a client attestation and returns its claims.
func (s *Server) openAttestation(ctx context.Context, a *config.Attestation, raw string) (*clientAttestationClaims, error) {
	var c clientAttestationClaims
	if a.Apple() || a.Android() {
		if err := s.keys.Verify(raw, keys.TypClientAttestation, &c); err == nil && c.Issuer == s.cfg().Issuer {
			return &c, nil
		}
	}
	if !a.Attester() {
		return nil, errors.New("not signed by Gatehouse")
	}
	tok, err := jwt.ParseSigned(raw, keys.Supported)
	if err != nil || len(tok.Headers) != 1 {
		return nil, errors.New("not a JWS signed with an asymmetric algorithm")
	}
	h := tok.Headers[0]
	if t, _ := h.ExtraHeaders[jose.HeaderType].(string); t != keys.TypClientAttestation {
		return nil, errors.New("typ must be " + keys.TypClientAttestation)
	}
	set := a.KeySet()
	if set == nil {
		if set, err = s.jwks.Get(ctx, a.JWKSURI, func(set *jose.JSONWebKeySet) bool { return h.KeyID == "" || len(set.Key(h.KeyID)) > 0 }); err != nil {
			return nil, err
		}
	}
	for _, k := range set.Keys {
		if (h.KeyID != "" && k.KeyID != h.KeyID) || !keys.KeyFits(k, h.Algorithm) {
			continue
		}
		c = clientAttestationClaims{}
		if tok.Claims(k.Key, &c) == nil {
			return &c, nil
		}
	}
	return nil, errors.New("signature does not verify with the attester's keys")
}

// attestationResult is what err says of an app, for the audit log.
func attestationResult(err *attestationError) string {
	switch {
	case err == nil:
		return attestationVerified
	case err.missing:
		return attestationMissing
	}
	return attestationInvalid
}

// checkGrantAttestation checks a token request for a code or grant whose app attested itself
// at the sign-in (draft §10.3): it must go on doing so, with the same key. With report nothing
// is refused, and the audit detail says what required would have found.
func (s *Server) checkGrantAttestation(r *http.Request, cl *client, attested bool, bind *cnf) (map[string]any, *attestationError) {
	if !attested || cl.Attestation == nil {
		return nil, nil
	}
	err := s.checkAttestation(r, cl, bind.dpopJKT())
	if cl.Attestation.Required() {
		return nil, err
	}
	return map[string]any{"attestation": attestationResult(err)}, nil
}

// ---- Gatehouse as the attester ----------------------------------------------------------------

// attestationChallenge is the answer of the challenge endpoint (draft §6.3).
type attestationChallenge struct {
	Challenge string `json:"attestation_challenge"`
}

// handleAttestationChallenge hands out a challenge for the platform's evidence, and with
// dpop.require_nonce a DPoP nonce. Nothing is kept of it until it is used.
func (s *Server) handleAttestationChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	s.setDPoPNonce(w)
	writeJSON(w, http.StatusOK, attestationChallenge{Challenge: s.newAttestationChallenge(time.Now())})
}

func (s *Server) attestationContext() string { return "attestation-challenge\x00" + s.cfg().Issuer }

// newAttestationChallenge is the time, sealed (with a random nonce, so each is different).
func (s *Server) newAttestationChallenge(now time.Time) string {
	return base64.RawURLEncoding.EncodeToString(s.box.Seal(binary.BigEndian.AppendUint64(nil, uint64(now.Unix())), s.attestationContext()))
}

// useAttestationChallenge reports whether c is a challenge of ours, current, and not used
// before.
func (s *Server) useAttestationChallenge(ctx context.Context, c string) (bool, error) {
	if len(c) > 128 {
		return false, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c)
	// (The decoder skips line breaks: with them, one challenge would have many spellings.)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != c {
		return false, nil
	}
	plain, err := s.box.Open(raw, s.attestationContext())
	if err != nil || len(plain) != 8 {
		return false, nil
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(plain)), 0)
	if now := time.Now(); issued.After(now.Add(time.Minute)) || now.Sub(issued) > attestationChallengeTTL {
		return false, nil
	}
	return s.store.UseJTI(ctx, store.JTIAttest, "", c, issued.Add(attestationChallengeTTL+time.Minute).Unix())
}

// attestationRequest is what an app sends to be attested: the platform's evidence the first
// time (Apple's attestation of a key, or an Android key's certificates), and later an
// assertion with the Apple key, or on Android nothing more than the DPoP proof.
type attestationRequest struct {
	ClientID  string `json:"client_id"`
	Platform  string `json:"platform"`
	Challenge string `json:"challenge"`
	// Apple, as the system returns them (base64).
	KeyID       string `json:"key_id"`
	Attestation []byte `json:"attestation"`
	Assertion   []byte `json:"assertion"`
	// Android: the certificate chain, the key's own first (base64 DER).
	Certificates [][]byte `json:"certificates"`
}

type attestationReply struct {
	ClientAttestation string `json:"client_attestation"`
	ExpiresIn         int64  `json:"expires_in"`
}

// errNotAttested: the app must send its evidence again (the first kind, not an assertion).
var errNotAttested = errors.New("nothing is known of this key: send the platform's attestation")

// handleAttestation turns the platform's evidence for an app into a client attestation for
// the key of the request's DPoP proof.
func (s *Server) handleAttestation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	var body attestationRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request")
		return
	}
	ctx := r.Context()
	cl, err := s.resolveClient(ctx, body.ClientID)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "unknown client")
		return
	}
	a := cl.Attestation
	if a == nil || (body.Platform == platformApple && !a.Apple()) || (body.Platform == platformAndroid && !a.Android()) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the client has no app attestation for this platform")
		return
	}
	if body.Platform != platformApple && body.Platform != platformAndroid {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "platform must be apple or android")
		return
	}
	proof, derr := s.checkDPoP(r, attestationPath, "")
	if derr == nil && proof == nil {
		derr = &dpopError{"invalid_dpop_proof", "send a DPoP proof from the key to attest"}
	}
	if derr != nil {
		s.writeDPoPError(w, derr)
		return
	}
	s.setDPoPNonce(w)
	switch ok, err := s.useAttestationChallenge(ctx, body.Challenge); {
	case err != nil:
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	case !ok:
		w.Header().Set(attestationChallengeHeader, s.newAttestationChallenge(time.Now()))
		writeOAuthError(w, http.StatusBadRequest, "use_attestation_challenge", "the challenge is unknown, used or expired: get a new one")
		return
	}
	app, err := s.attestApp(ctx, a, cl.ID, &body, proof.JKT)
	var refused *appattest.Error
	switch {
	case errors.Is(err, errNotAttested):
		writeOAuthError(w, http.StatusBadRequest, errFreshAttestation, err.Error())
		return
	case errors.As(err, &refused):
		s.noteAttestationFailure(r, cl.ID, body.Platform, refused.Reason)
		// (The reason is for the operator: a forger learns nothing of how close they are.)
		writeOAuthError(w, http.StatusBadRequest, errInvalidAttestation, "the platform's evidence was refused")
		return
	case err != nil:
		s.log.Warn("app attestation not decided", "client_id", cl.ID, "platform", body.Platform, "err", err)
		w.Header().Set("Retry-After", "60")
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "try again later")
		return
	}
	if app.New {
		s.audit(r, store.AuditEvent{Event: "app_attested", ClientID: cl.ID, Detail: map[string]any{"platform": body.Platform, "app": app.Name}})
	}
	now := time.Now()
	c := clientAttestationClaims{Issuer: s.cfg().Issuer, Subject: cl.ID, IssuedAt: now.Unix(), Expiry: now.Add(attestationTTL).Unix()}
	c.Cnf.JWK = jose.JSONWebKey{Key: proof.Key.Key}
	token, err := s.keys.Sign(keys.TypClientAttestation, c)
	if err != nil {
		s.log.Error("sign client attestation", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(w, http.StatusOK, attestationReply{ClientAttestation: token, ExpiresIn: int64(attestationTTL.Seconds())})
}

// noteAttestationFailure records refused evidence, within the limits of refused sign-ins:
// anyone can send some.
func (s *Server) noteAttestationFailure(r *http.Request, clientID, platform, reason string) {
	if !s.refusals.network.Allow(clientnet.Prefix(ipFrom(r.Context()), 24, 48)) || !s.refusals.all.Allow("") {
		return
	}
	s.audit(r, store.AuditEvent{Event: "app_attestation_failed", ClientID: clientID, Detail: map[string]any{"platform": platform, "reason": reason}})
}

// attestedApp is an app whose evidence was good.
type attestedApp struct {
	Name string // the app ID or package
	New  bool   // attested with the platform's evidence, rather than known already
}

// clientDataHash is what an Apple key signs: the challenge, and the DPoP key it vouches for.
func clientDataHash(challenge, jkt string) []byte {
	sum := sha256.Sum256([]byte(challenge + "." + jkt))
	return sum[:]
}

// attestApp checks an app's evidence for the DPoP key jkt. An *appattest.Error refuses it.
func (s *Server) attestApp(ctx context.Context, a *config.Attestation, clientID string, body *attestationRequest, jkt string) (*attestedApp, error) {
	inst := store.AppInstance{ClientID: clientID, Platform: body.Platform}
	hash := clientDataHash(body.Challenge, jkt)
	switch {
	case body.Platform == platformApple && len(body.Attestation) > 0:
		keyID, err := base64.StdEncoding.DecodeString(body.KeyID)
		if err != nil {
			return nil, &appattest.Error{Reason: "key_id is not base64"}
		}
		k, err := s.appleApps(a).Attest(body.Attestation, hash, keyID)
		if err != nil {
			return nil, err
		}
		inst.App, inst.PublicKey, inst.Development = k.AppID, k.PublicKey, k.Development
	case body.Platform == platformAndroid && len(body.Certificates) > 0:
		k, err := s.androidApps(a).Attest(ctx, body.Certificates, []byte(body.Challenge))
		if err != nil {
			return nil, err
		}
		// The attested key is the DPoP key itself.
		pub, ok := k.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, &appattest.Error{Reason: "not an elliptic curve key"}
		}
		if got, err := dpop.Thumbprint(jose.JSONWebKey{Key: pub}); err != nil || got != jkt {
			return nil, &appattest.Error{Reason: "the attested key is not the DPoP proof's"}
		}
		inst.App, inst.Serials, inst.Certificates = k.Package, strings.Join(k.Serials, " "), strings.Join(k.Certificates, " ")
	default:
		return s.attestAgain(ctx, a, clientID, body, jkt, hash)
	}
	if err := s.store.PutAppInstance(ctx, jkt, inst); err != nil {
		return nil, err
	}
	return &attestedApp{Name: inst.App, New: true}, nil
}

// attestAgain renews the attestation of an app that sent the platform's evidence before.
func (s *Server) attestAgain(ctx context.Context, a *config.Attestation, clientID string, body *attestationRequest, jkt string, hash []byte) (*attestedApp, error) {
	inst, err := s.store.AppInstance(ctx, clientID, jkt)
	if errors.Is(err, store.ErrNotFound) || err == nil && inst.Platform != body.Platform {
		return nil, errNotAttested
	}
	if err != nil {
		return nil, err
	}
	counter := int64(0)
	switch body.Platform {
	case platformApple:
		n, err := s.appleApps(a).Assert(body.Assertion, hash, &appattest.AppleKey{AppID: inst.App, PublicKey: inst.PublicKey, Development: inst.Development}, uint32(inst.Counter))
		if err != nil {
			return nil, err
		}
		counter = int64(n)
	case platformAndroid:
		// The key can't have left the hardware, and the proof shows the app still has it.
		if !slices.Contains(a.AndroidPackages, inst.App) {
			return nil, &appattest.Error{Reason: "not one of the client's apps any more"}
		}
		for _, c := range strings.Fields(inst.Certificates) {
			if !slices.Contains(a.AndroidCertificates, c) {
				return nil, &appattest.Error{Reason: "signed with a certificate that isn't the client's any more"}
			}
		}
		revoked, err := s.androidStatus.Revoked(ctx, strings.Fields(inst.Serials))
		if err != nil {
			return nil, err
		}
		if revoked {
			return nil, &appattest.Error{Reason: "Google revoked the device's attestation key"}
		}
	}
	ok, err := s.store.AppInstanceSeen(ctx, inst, counter)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &appattest.Error{Reason: "the counter didn't go up"}
	}
	return &attestedApp{Name: inst.App}, nil
}

func (s *Server) appleApps(a *config.Attestation) *appattest.Apple {
	return &appattest.Apple{AppIDs: a.AppleAppIDs, Development: a.AppleDevelopment, Roots: s.attestRoots.Apple}
}

func (s *Server) androidApps(a *config.Attestation) *appattest.Android {
	return &appattest.Android{Packages: a.AndroidPackages, Certificates: a.AndroidCertificates, Roots: s.attestRoots.Android, Revoked: s.androidStatus.Revoked}
}
