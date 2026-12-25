package server

import (
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/dpop"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// DPoP (RFC 9449): a client proves at the token endpoint that it holds a key, and its access
// tokens are bound to that key (cnf.jkt, token_type DPoP), so a stolen token is useless
// without the key. A public client's refresh tokens are bound to it too. Gatehouse's own
// resource endpoint, userinfo, checks the proof for bound tokens.

// dpopError is why a request's DPoP proof was refused: the OAuth error code, and for
// use_dpop_nonce the nonce the client should use.
type dpopError struct {
	code, desc string
}

// checkDPoP checks the request's DPoP proof, if it has one, for a request to endpoint (a
// path under the issuer). accessToken is the token it comes with, at a resource endpoint.
// It returns nil, nil when there is no proof.
func (s *Server) checkDPoP(r *http.Request, path, accessToken string) (*dpop.Proof, *dpopError) {
	vals := r.Header.Values(dpop.HeaderName)
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > 1 {
		return nil, &dpopError{"invalid_dpop_proof", "send one DPoP proof"}
	}
	p, err := dpop.Check(vals[0], dpop.Options{
		Method: r.Method, URL: s.cfg().URL(path), AccessToken: accessToken, MaxAge: s.cfg().DPoP.ProofMaxAge.D(),
	})
	if err != nil {
		return nil, &dpopError{"invalid_dpop_proof", err.Error()}
	}
	if s.cfg().DPoP.RequireNonce && !s.dpopNonceValid(p.Nonce) {
		return nil, &dpopError{"use_dpop_nonce", "use the nonce in the DPoP-Nonce header"}
	}
	// Each proof is used once: remembered for as long as its iat would be accepted.
	exp := p.IssuedAt.Add(s.cfg().DPoP.ProofMaxAge.D() + time.Minute).Unix()
	fresh, err := s.store.UseJTI(r.Context(), store.JTIDPoP, p.JKT, p.JTI, exp)
	if err != nil {
		return nil, &dpopError{"server_error", ""}
	}
	if !fresh {
		return nil, &dpopError{"invalid_dpop_proof", "the proof was already used"}
	}
	return p, nil
}

// dpopNonce hands out a server nonce (RFC 9449 §8): the time, sealed with the realm's
// secret key, so any instance sharing the key accepts it until dpop.nonce_ttl has passed.
func (s *Server) dpopNonce() string {
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(time.Now().Unix()))
	return base64.RawURLEncoding.EncodeToString(s.box.Seal(t[:], s.dpopNonceContext()))
}

func (s *Server) dpopNonceContext() string { return "dpop-nonce\x00" + s.cfg().Issuer }

func (s *Server) dpopNonceValid(n string) bool {
	if n == "" || len(n) > 128 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil {
		return false
	}
	plain, err := s.box.Open(raw, s.dpopNonceContext())
	if err != nil || len(plain) != 8 {
		return false
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(plain)), 0)
	now := time.Now()
	return !issued.After(now.Add(time.Minute)) && now.Sub(issued) <= s.cfg().DPoP.NonceTTL.D()
}

// setDPoPNonce gives the client a fresh nonce, when nonces are required.
func (s *Server) setDPoPNonce(w http.ResponseWriter) {
	if s.cfg().DPoP.RequireNonce {
		w.Header().Set(dpop.NonceHeader, s.dpopNonce())
	}
}

// writeDPoPError answers a token or PAR request whose proof was refused (RFC 9449 §5.2).
func (s *Server) writeDPoPError(w http.ResponseWriter, e *dpopError) {
	if e.code == "server_error" {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.setDPoPNonce(w)
	writeOAuthError(w, http.StatusBadRequest, e.code, e.desc)
}

// dpopAlgs lists the algorithms accepted for proofs.
func dpopAlgs() []string { return keys.AssertionAlgorithms() }

// dpopChallenge is the WWW-Authenticate value for a DPoP resource request (RFC 9449 §7.1).
func dpopChallenge(code string) string {
	v := `DPoP algs="` + strings.Join(dpopAlgs(), " ") + `"`
	if code != "" {
		v += `, error="` + code + `"`
	}
	return v
}
