package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// Client authentication at the token, revocation and introspection endpoints:
// client_secret_basic and client_secret_post, private_key_jwt (RFC 7523 client assertions,
// OIDC Core §9), tls_client_auth and self_signed_tls_client_auth (RFC 8705, with the
// certificate passed on by a trusted TLS proxy), and none for public clients.

const (
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// assertionMaxLife is how far in the future a client assertion's exp may be.
	assertionMaxLife = 5 * time.Minute
	assertionLeeway  = 30 * time.Second
)

// authenticateClient authenticates the client of a request to endpoint (the URL called,
// which a client assertion may name as its audience). The second result is false when it
// already wrote an error.
func (s *Server) authenticateClient(w http.ResponseWriter, r *http.Request, form url.Values, endpoint string) (*client, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		var err1, err2 error
		id, err1 = url.QueryUnescape(id)
		secret, err2 = url.QueryUnescape(secret)
		if err1 != nil || err2 != nil {
			basic = false
		}
	}
	assertion, aType := form.Get("client_assertion"), form.Get("client_assertion_type")
	hasAssertion := assertion != "" || aType != ""
	formSecret := form.Get("client_secret")
	n := 0
	for _, b := range []bool{basic, hasAssertion, formSecret != ""} {
		if b {
			n++
		}
	}
	if n > 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "use one client authentication method")
		return nil, false
	}
	fail := func() (*client, bool) {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="gatehouse"`)
		}
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return nil, false
	}
	method := ""
	var tok *jwt.JSONWebToken
	switch {
	case basic:
		method = config.AuthSecretBasic
	case hasAssertion:
		if aType != assertionType || assertion == "" {
			return fail()
		}
		var err error
		if tok, err = jwt.ParseSigned(assertion, keys.Supported); err != nil || len(tok.Headers) != 1 {
			return fail()
		}
		// The client is found by the assertion's subject; nothing in it counts until its
		// signature has been checked against that client's keys.
		var unverified jwt.Claims
		if err := tok.UnsafeClaimsWithoutVerification(&unverified); err != nil {
			return fail()
		}
		id, method = unverified.Subject, config.AuthPrivateKeyJWT
	case formSecret != "":
		id, secret, method = form.Get("client_id"), formSecret, config.AuthSecretPost
	default:
		id = form.Get("client_id")
	}
	if fid := form.Get("client_id"); fid != "" && fid != id {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id mismatch")
		return nil, false
	}
	cl, err := s.resolveClient(r.Context(), id)
	if err != nil {
		return fail()
	}
	switch method {
	case config.AuthSecretBasic, config.AuthSecretPost:
		// A public client that sends an empty password in Basic (some libraries do) is
		// still a public client.
		if basic && secret == "" && cl.allowsAuth(config.AuthNone) {
			return cl, true
		}
		if !cl.allowsAuth(method) || cl.checkSecret == nil || !cl.checkSecret(secret) {
			return fail()
		}
	case config.AuthPrivateKeyJWT:
		if !cl.allowsAuth(method) {
			return fail()
		}
		if err := s.verifyAssertion(r.Context(), cl, tok, endpoint); err != nil {
			s.log.Info("client assertion refused", "client_id", truncate(cl.ID, 256), "reason", err.Error())
			return fail()
		}
	default:
		switch {
		case cl.allowsAuth(config.AuthTLS):
			if cert := s.clientCert(r); cert == nil || !s.certMatchesPKI(cl, cert) {
				return fail()
			}
		case cl.allowsAuth(config.AuthSelfSignedTLS):
			if cert := s.clientCert(r); cert == nil || !s.certMatchesKeys(r.Context(), cl, cert) {
				return fail()
			}
		case cl.allowsAuth(config.AuthNone):
		default:
			return fail()
		}
	}
	return cl, true
}

// clientKeys returns the client's public keys. With has set and a jwks_uri whose cached
// keys don't satisfy it, the keys are fetched again.
func (s *Server) clientKeys(ctx context.Context, cl *client, has func(*jose.JSONWebKeySet) bool) (*jose.JSONWebKeySet, error) {
	if cl.JWKS != nil {
		return cl.JWKS, nil
	}
	if cl.JWKSURI != "" {
		return s.jwks.Get(ctx, cl.JWKSURI, has)
	}
	return nil, errors.New("the client has no keys")
}

// verifyClientSigned checks a JWT's signature against the client's keys (the one its kid
// names, or any that suits its alg) and decodes its claims into dest.
func (s *Server) verifyClientSigned(ctx context.Context, cl *client, tok *jwt.JSONWebToken, dest ...any) error {
	h := tok.Headers[0]
	set, err := s.clientKeys(ctx, cl, func(set *jose.JSONWebKeySet) bool { return h.KeyID == "" || len(set.Key(h.KeyID)) > 0 })
	if err != nil {
		return err
	}
	for _, k := range set.Keys {
		if (h.KeyID != "" && k.KeyID != h.KeyID) || !keys.KeyFits(k, h.Algorithm) {
			continue
		}
		if tok.Claims(k.Key, dest...) == nil {
			return nil
		}
	}
	return errors.New("signature does not verify with the client's keys")
}

type assertionClaims struct {
	jwt.Claims
}

// verifyAssertion checks a private_key_jwt client assertion (RFC 7523 §3).
func (s *Server) verifyAssertion(ctx context.Context, cl *client, tok *jwt.JSONWebToken, endpoint string) error {
	h := tok.Headers[0]
	// RFC 7523bis names the type client-authentication+jwt; JWT and no type are what
	// clients send today. Anything else (an access or ID token) is refused.
	if t, ok := h.ExtraHeaders[jose.HeaderType].(string); ok {
		t = strings.TrimPrefix(strings.ToLower(t), "application/")
		if t != "jwt" && t != "client-authentication+jwt" {
			return errors.New("wrong typ")
		}
	}
	var c assertionClaims
	if err := s.verifyClientSigned(ctx, cl, tok, &c); err != nil {
		return err
	}
	if c.Issuer != cl.ID || c.Subject != cl.ID {
		return errors.New("iss and sub must be the client_id")
	}
	// The audience is Gatehouse: its issuer identifier (what RFC 7523bis and FAPI 2.0 ask
	// for), or the URL of the token endpoint or of the endpoint called (OIDC Core §9).
	okAud := map[string]bool{s.cfg().Issuer: true, s.cfg().URL("/token"): true, endpoint: true}
	if len(c.Audience) == 0 {
		return errors.New("no aud")
	}
	for _, a := range c.Audience {
		if !okAud[a] {
			return errors.New("aud is not this server")
		}
	}
	now := time.Now()
	if c.Expiry == nil {
		return errors.New("no exp")
	}
	exp := c.Expiry.Time()
	if now.After(exp.Add(assertionLeeway)) {
		return errors.New("expired")
	}
	if exp.After(now.Add(assertionMaxLife + assertionLeeway)) {
		return errors.New("exp is too far in the future")
	}
	if c.NotBefore != nil && c.NotBefore.Time().After(now.Add(assertionLeeway)) {
		return errors.New("not yet valid")
	}
	if c.IssuedAt != nil && c.IssuedAt.Time().After(now.Add(assertionLeeway)) {
		return errors.New("issued in the future")
	}
	if c.ID == "" || len(c.ID) > 512 {
		return errors.New("jti is missing or too long")
	}
	fresh, err := s.store.UseJTI(ctx, store.JTIAssertion, cl.ID, c.ID, exp.Add(assertionLeeway).Unix())
	if err != nil {
		return err
	}
	if !fresh {
		return errors.New("jti was already used")
	}
	return nil
}

// ---- client certificates ------------------------------------------------------------------

// clientCert is the TLS client certificate the proxy passed on, or nil. The header counts
// only when the request comes straight from a trusted proxy.
func (s *Server) clientCert(r *http.Request) *x509.Certificate {
	name := s.cfg().MTLS.ClientCertHeader
	if name == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip == nil || !s.cfg().TrustedProxy(ip) {
		return nil
	}
	vals := r.Header.Values(name)
	if len(vals) != 1 {
		return nil
	}
	cert, err := parseCertHeader(vals[0])
	if err != nil {
		return nil
	}
	return cert
}

// parseCertHeader reads a certificate in the forms proxies send: RFC 9440 (:base64 DER:),
// Envoy's X-Forwarded-Client-Cert (Cert="URL-encoded PEM"), URL-encoded PEM (nginx
// $ssl_client_escaped_cert), PEM with its line breaks replaced, or base64 DER.
func parseCertHeader(v string) (*x509.Certificate, error) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 32<<10 {
		return nil, errors.New("no certificate")
	}
	if len(v) > 2 && v[0] == ':' && v[len(v)-1] == ':' {
		der, err := base64.StdEncoding.DecodeString(v[1 : len(v)-1])
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	}
	if i := strings.Index(v, `Cert="`); i >= 0 {
		if strings.Contains(v[i+6:], `Cert="`) {
			return nil, errors.New("more than one certificate") // one hop only
		}
		rest := v[i+6:]
		j := strings.IndexByte(rest, '"')
		if j < 0 {
			return nil, errors.New("malformed X-Forwarded-Client-Cert")
		}
		v = rest[:j]
	}
	if strings.Contains(v, "%") {
		u, err := url.PathUnescape(v)
		if err != nil {
			return nil, err
		}
		v = u
	}
	const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	// Form encoding writes the markers' spaces as + (and + in base64 stays +).
	v = strings.NewReplacer("BEGIN+CERTIFICATE", "BEGIN CERTIFICATE", "END+CERTIFICATE", "END CERTIFICATE").Replace(v)
	if i := strings.Index(v, begin); i >= 0 {
		body := v[i+len(begin):]
		j := strings.Index(body, end)
		if j < 0 {
			return nil, errors.New("malformed PEM")
		}
		if strings.Contains(body[j+len(end):], begin) {
			return nil, errors.New("more than one certificate")
		}
		v = body[:j]
	}
	v = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, v)
	der, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, err
	}
	if p, _ := pem.Decode(der); p != nil {
		return nil, errors.New("unexpected PEM")
	}
	return x509.ParseCertificate(der)
}

// certThumbprint is the x5t#S256 of a certificate (RFC 8705 §3.1).
func certThumbprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// certMatchesPKI checks a tls_client_auth certificate: it chains to mtls.ca_file for client
// authentication, and carries the client's registered subject or name.
func (s *Server) certMatchesPKI(cl *client, cert *x509.Certificate) bool {
	roots := s.cfg().MTLS.Roots()
	if roots == nil {
		return false
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return false
	}
	switch cl.TLSKind {
	case "tls_client_auth_subject_dn":
		return normalizeDN(cert.Subject.String()) == normalizeDN(cl.TLSValue)
	case "tls_client_auth_san_dns":
		for _, n := range cert.DNSNames {
			if strings.EqualFold(n, cl.TLSValue) {
				return true
			}
		}
	case "tls_client_auth_san_uri":
		for _, u := range cert.URIs {
			if u.String() == cl.TLSValue {
				return true
			}
		}
	case "tls_client_auth_san_ip":
		want := net.ParseIP(cl.TLSValue)
		for _, ip := range cert.IPAddresses {
			if want != nil && ip.Equal(want) {
				return true
			}
		}
	case "tls_client_auth_san_email":
		for _, e := range cert.EmailAddresses {
			if strings.EqualFold(e, cl.TLSValue) {
				return true
			}
		}
	}
	return false
}

// certMatchesKeys checks a self_signed_tls_client_auth certificate: its public key is one of
// the client's registered keys.
func (s *Server) certMatchesKeys(ctx context.Context, cl *client, cert *x509.Certificate) bool {
	has := func(set *jose.JSONWebKeySet) bool {
		for _, k := range set.Keys {
			if keys.SameKey(k, cert.PublicKey) {
				return true
			}
		}
		return false
	}
	set, err := s.clientKeys(ctx, cl, has)
	return err == nil && has(set)
}

// normalizeDN puts a distinguished name in a form two spellings of it share: attribute
// types in upper case, no spaces around the separators, and the attributes in a fixed
// order, since tools print names most specific first (RFC 4514: CN=..., O=..., C=...) or
// the other way round (OpenSSL: C=..., O=..., CN=...).
func normalizeDN(dn string) string {
	var parts []string
	cur := strings.Builder{}
	esc := false
	flush := func() {
		p := strings.TrimSpace(cur.String())
		if t, v, ok := strings.Cut(p, "="); ok {
			p = strings.ToUpper(strings.TrimSpace(t)) + "=" + strings.TrimSpace(v)
		}
		parts = append(parts, p)
		cur.Reset()
	}
	for _, r := range dn {
		switch {
		case esc:
			esc = false
		case r == '\\':
			esc = true
		case r == ',' || r == ';':
			flush()
			continue
		}
		cur.WriteRune(r)
	}
	flush()
	slices.Sort(parts)
	return strings.Join(parts, ",")
}
