package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/store"
)

// Machine-to-machine: client credentials, private_key_jwt, mTLS client authentication,
// certificate-bound tokens and token introspection.

const (
	billingURL    = "https://billing.example.com/api"
	billingSecret = "billing-introspection-secret"
	workerSecret  = "worker-secret-value"
	keysURL       = "https://keys.example.com/worker/jwks.json"
)

// clientKey is a client's signing key and its public JWK Set (as JSON).
type clientKey struct {
	priv *ecdsa.PrivateKey
	kid  string
}

func newClientKey(t *testing.T, kid string) *clientKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &clientKey{priv: k, kid: kid}
}

func (k *clientKey) jwks(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.priv.PublicKey, KeyID: k.kid, Algorithm: "ES256", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// testAssertion are the claims of a client assertion, as a test may get them wrong.
type testAssertion struct {
	Issuer    string       `json:"iss"`
	Subject   string       `json:"sub"`
	Audience  testAudience `json:"aud"`
	IssuedAt  int64        `json:"iat"`
	Expiry    int64        `json:"exp,omitempty"` // 0: none
	NotBefore int64        `json:"nbf,omitempty"`
	JTI       string       `json:"jti,omitempty"` // "": none
}

// testAudience is aud as one string, or as a list when list is set (even of one value,
// which jwt.Audience would send as a string).
type testAudience struct {
	one  string
	list []string
}

func (a testAudience) MarshalJSON() ([]byte, error) {
	if a.list != nil {
		return json.Marshal(a.list)
	}
	return json.Marshal(a.one)
}

// assertion signs a client assertion; change edits the claims first.
func (k *clientKey) assertion(t *testing.T, clientID, aud string, change func(*testAssertion), headers ...map[jose.HeaderKey]any) string {
	t.Helper()
	now := time.Now()
	c := &testAssertion{Issuer: clientID, Subject: clientID, Audience: testAudience{one: aud}, IssuedAt: now.Unix(), Expiry: now.Add(time.Minute).Unix(), JTI: store.NewID()}
	if change != nil {
		change(c)
	}
	opts := (&jose.SignerOptions{}).WithHeader("kid", k.kid).WithType("JWT")
	for _, h := range headers {
		for hk, hv := range h {
			opts = opts.WithHeader(hk, hv)
		}
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv}, opts)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(sig).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func assertionForm(a string) url.Values {
	return url.Values{"client_assertion_type": {assertionType}, "client_assertion": {a}}
}

// post sends a form to an endpoint, with optional Basic credentials and headers.
func merge(a, b url.Values) url.Values {
	out := url.Values{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func machineYAML(jwtKey *clientKey, t *testing.T) []string {
	return []string{
		"resources+:\n" + `  - url: ` + billingURL + `
    name: Billing
    scopes: [billing:read, billing:write]
    access: {any_user: true}
    introspection: {client_id: billing-api, secret_hash: "` + config.HashSecret(billingSecret) + `"}
`,
		"clients+:\n" + `  - client_id: worker
    secret_hash: "` + config.HashSecret(workerSecret) + `"
    grant_types: [client_credentials]
    scopes: [billing:read]
    resources: [` + billingURL + `]
  - client_id: jwt-worker
    grant_types: [client_credentials]
    jwks: ` + jwtKey.jwks(t) + `
    scopes: [billing:read, billing:write]
    resources: [` + billingURL + `, ` + resourceURL + `]
  - client_id: uri-worker
    grant_types: [client_credentials]
    jwks_uri: ` + keysURL + `
    scopes: [billing:read]
    resources: [` + billingURL + `]
`,
	}
}

func TestClientCredentials(t *testing.T) {
	key := newClientKey(t, "k1")
	e := newEnv(t, machineYAML(key, t)...)
	cc := url.Values{"grant_type": {"client_credentials"}}

	st, tok := e.requestToken(cc, "worker", workerSecret)
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, tok)
	}
	if tok.RefreshToken != "" || tok.IDToken != "" || tok.Scope != "billing:read" || tok.TokenType != "Bearer" {
		t.Errorf("response: %v", tok)
	}
	c := atClaims(t, tok.AccessToken)
	if c.Subject != "worker" || c.ClientID != "worker" || c.Audience != billingURL || c.GrantID != "" || c.AuthTime != 0 {
		t.Errorf("claims: %v", c)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "client_token_issued", 5); len(evs) != 1 || evs[0].ClientID != "worker" {
		t.Errorf("audit: %v", evs)
	}

	for name, tc := range map[string]struct {
		form       url.Values
		user, pass string
		status     int
		err        string
	}{
		"scope it lacks":         {merge(cc, url.Values{"scope": {"billing:write"}}), "worker", workerSecret, 400, "invalid_scope"},
		"openid":                 {merge(cc, url.Values{"scope": {"openid"}}), "worker", workerSecret, 400, "invalid_scope"},
		"resource it can't use":  {merge(cc, url.Values{"resource": {resourceURL}}), "worker", workerSecret, 400, "invalid_target"},
		"wrong secret":           {cc, "worker", "nope", 401, "invalid_client"},
		"no credentials":         {merge(cc, url.Values{"client_id": {"worker"}}), "", "", 401, "invalid_client"},
		"client without grant":   {cc, "web", e.webCSec, 400, "unauthorized_client"},
		"public client":          {merge(cc, url.Values{"client_id": {"spa"}}), "", "", 400, "unauthorized_client"},
		"code grant for cc-only": {url.Values{"grant_type": {"authorization_code"}, "code": {"x"}}, "worker", workerSecret, 400, "unauthorized_client"},
	} {
		st, out := e.requestToken(tc.form, tc.user, tc.pass)
		if st != tc.status || out.Error != tc.err {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}

	// A client with several resources names one; the scopes are those it has at that resource.
	a := key.assertion(t, "jwt-worker", e.issuer, nil)
	if st, out := e.requestToken(merge(cc, assertionForm(a)), "", ""); st != 400 || out.Error != "invalid_target" {
		t.Errorf("no resource: %d %v", st, out)
	}
	a = key.assertion(t, "jwt-worker", e.issuer, nil)
	st, tok = e.requestToken(merge(cc, merge(assertionForm(a), url.Values{"resource": {billingURL}})), "", "")
	if st != 200 || tok.Scope != "billing:read billing:write" {
		t.Errorf("jwt-worker: %d %v", st, tok)
	}
	a = key.assertion(t, "jwt-worker", e.issuer, nil)
	st, tok = e.requestToken(merge(cc, merge(assertionForm(a), url.Values{"resource": {resourceURL}})), "", "")
	if st != 200 || tok.Scope != "" {
		t.Errorf("jwt-worker, a resource without its scopes: %d %v", st, tok)
	}

	// A client-credentials client can't sign anyone in.
	if res := e.browser().get(e.authorizeURL(&authReq{clientID: "worker", redirect: webRedirect})); res.StatusCode != 303 ||
		!strings.Contains(res.Header.Get("Location"), "invalid_client") {
		t.Errorf("authorize with a client-credentials client: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestPrivateKeyJWT(t *testing.T) {
	key := newClientKey(t, "k1")
	e := newEnv(t, machineYAML(key, t)...)
	cc := url.Values{"grant_type": {"client_credentials"}, "resource": {billingURL}}
	try := func(a string, extra url.Values) (int, tokenReply) {
		return e.requestToken(merge(merge(cc, assertionForm(a)), extra), "", "")
	}

	a := key.assertion(t, "jwt-worker", e.issuer, nil)
	if st, out := try(a, nil); st != 200 {
		t.Fatalf("assertion: %d %v", st, out)
	}
	if st, _ := try(a, nil); st != 401 {
		t.Errorf("a replayed assertion was accepted: %d", st)
	}
	for _, aud := range []testAudience{{one: e.issuer + "/token"}, {list: []string{e.issuer}}} {
		if st, out := try(key.assertion(t, "jwt-worker", "", func(c *testAssertion) { c.Audience = aud }), nil); st != 200 {
			t.Errorf("aud %v: %d %v", aud, st, out)
		}
	}
	if st, out := try(key.assertion(t, "jwt-worker", e.issuer, nil), url.Values{"client_id": {"jwt-worker"}}); st != 200 {
		t.Errorf("with client_id: %d %v", st, out)
	}

	other := newClientKey(t, "k1")
	hs, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	hsTok, _ := jwt.Signed(hs).Claims(testAssertion{Issuer: "jwt-worker", Subject: "jwt-worker", Audience: testAudience{one: e.issuer}, Expiry: time.Now().Add(time.Minute).Unix(), JTI: "x"}).Serialize()
	for name, a := range map[string]string{
		"other key":      other.assertion(t, "jwt-worker", e.issuer, nil),
		"HS256":          hsTok,
		"other audience": key.assertion(t, "jwt-worker", "https://elsewhere.example.com", nil),
		"mixed audience": key.assertion(t, "jwt-worker", "", func(c *testAssertion) {
			c.Audience = testAudience{list: []string{e.issuer, "https://elsewhere.example.com"}}
		}),
		"expired":          key.assertion(t, "jwt-worker", e.issuer, func(c *testAssertion) { c.Expiry = time.Now().Add(-2 * time.Minute).Unix() }),
		"long-lived":       key.assertion(t, "jwt-worker", e.issuer, func(c *testAssertion) { c.Expiry = time.Now().Add(time.Hour).Unix() }),
		"no exp":           key.assertion(t, "jwt-worker", e.issuer, func(c *testAssertion) { c.Expiry = 0 }),
		"not yet valid":    key.assertion(t, "jwt-worker", e.issuer, func(c *testAssertion) { c.NotBefore = time.Now().Add(2 * time.Minute).Unix() }),
		"no jti":           key.assertion(t, "jwt-worker", e.issuer, func(c *testAssertion) { c.JTI = "" }),
		"iss is not sub":   key.assertion(t, "jwt-worker", e.issuer, func(c *testAssertion) { c.Issuer = "worker" }),
		"another client":   key.assertion(t, "worker", e.issuer, nil),
		"access token typ": key.assertion(t, "jwt-worker", e.issuer, nil, map[jose.HeaderKey]any{jose.HeaderType: "at+jwt"}),
		"garbage":          "not.a.jwt",
	} {
		if st, out := try(a, nil); st != 401 || out.Error != "invalid_client" {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	// One authentication method at a time, and the client's own.
	a = key.assertion(t, "jwt-worker", e.issuer, nil)
	if st, out := try(a, url.Values{"client_secret": {"x"}}); st != 400 || out.Error != "invalid_request" {
		t.Errorf("assertion and secret: %d %v", st, out)
	}
	if st, _ := try(a, url.Values{"client_id": {"worker"}}); st != 400 {
		t.Errorf("client_id mismatch: %d", st)
	}
	if st, _ := try(key.assertion(t, "jwt-worker", e.issuer, nil, map[jose.HeaderKey]any{}), url.Values{"client_assertion_type": {"urn:other"}}); st != 401 {
		t.Errorf("other assertion type: %d", st)
	}
	if st, _ := e.requestToken(cc, "worker", "x"); st != 401 {
		t.Errorf("basic for a jwt client: %d", st)
	}
	// A secret client can't switch to an assertion.
	if st, _ := e.requestToken(merge(url.Values{"grant_type": {"client_credentials"}}, assertionForm(key.assertion(t, "worker", e.issuer, nil))), "", ""); st != 401 {
		t.Errorf("assertion for a secret client: %d", st)
	}
}

func TestPrivateKeyJWTURI(t *testing.T) {
	key := newClientKey(t, "k1")
	e := newEnv(t, machineYAML(key, t)...)
	uriKey := newClientKey(t, "u1")
	e.jwks.docs[keysURL] = uriKey.jwks(t)
	cc := url.Values{"grant_type": {"client_credentials"}}
	for range 2 {
		if st, out := e.requestToken(merge(cc, assertionForm(uriKey.assertion(t, "uri-worker", e.issuer, nil))), "", ""); st != 200 {
			t.Fatalf("jwks_uri: %d %v", st, out)
		}
	}
	if hits := e.jwks.hits[keysURL]; hits != 1 {
		t.Errorf("jwks_uri fetched %d times, want once", hits)
	}
	// An unknown kid refetches, at most every 30 seconds.
	if st, _ := e.requestToken(merge(cc, assertionForm(newClientKey(t, "u2").assertion(t, "uri-worker", e.issuer, nil))), "", ""); st != 401 {
		t.Errorf("unknown key accepted: %d", st)
	}
	if hits := e.jwks.hits[keysURL]; hits != 1 {
		t.Errorf("jwks_uri refetched within 30 s: %d", hits)
	}
	// A key set with a private key in it is never used.
	priv, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: uriKey.priv, KeyID: "u1", Algorithm: "ES256"}}})
	e2 := newEnv(t, machineYAML(key, t)...)
	e2.jwks.docs[keysURL] = string(priv)
	if st, _ := e2.requestToken(merge(cc, assertionForm(uriKey.assertion(t, "uri-worker", e2.issuer, nil))), "", ""); st != 401 {
		t.Errorf("a key set with a private key was used: %d", st)
	}
}

func TestIntrospection(t *testing.T) {
	key := newClientKey(t, "k1")
	e := newEnv(t, machineYAML(key, t)...)
	_, tok := e.requestToken(url.Values{"grant_type": {"client_credentials"}}, "worker", workerSecret)
	at := tok.AccessToken
	introReply := func(token, user, pass string, extra url.Values) (int, reply) {
		return e.postForm("/introspect", merge(url.Values{"token": {token}}, extra), user, pass, nil)
	}
	intro := func(token, user, pass string, extra url.Values) (int, introspection) {
		st, out := introReply(token, user, pass, extra)
		return st, as[introspection](out)
	}

	// The resource server the token is for.
	st, out := intro(at, "billing-api", billingSecret, nil)
	if st != 200 || !out.Active || out.Subject != "worker" || out.ClientID != "worker" || out.Audience != billingURL ||
		out.Scope != "billing:read" || out.TokenType != "Bearer" || out.Issuer != e.issuer || out.Expiry == 0 {
		t.Fatalf("introspect: %d %+v", st, out)
	}
	if st, out := e.postForm("/introspect", url.Values{"token": {at}, "client_id": {"billing-api"}, "client_secret": {billingSecret}}, "", "", nil); st != 200 || !as[introspection](out).Active {
		t.Errorf("client_secret_post: %d %v", st, out)
	}
	// The client it was issued to.
	if st, out := intro(at, "worker", workerSecret, nil); st != 200 || !out.Active {
		t.Errorf("own client: %d %+v", st, out)
	}
	// Anyone else sees nothing.
	if st, out := introReply(at, "web", e.webCSec, nil); st != 200 || out.String() != `{"active":false}` {
		t.Errorf("another client: %d %v", st, out)
	}
	// Callers must authenticate, and public clients can't.
	for name, f := range map[string]func() (int, reply){
		"wrong secret":  func() (int, reply) { return introReply(at, "billing-api", "nope", nil) },
		"nobody":        func() (int, reply) { return introReply(at, "", "", nil) },
		"public client": func() (int, reply) { return introReply(at, "", "", url.Values{"client_id": {"spa"}}) },
	} {
		if st, out := f(); st != 401 || out.Error != "invalid_client" {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	if st, _ := introReply("", "billing-api", billingSecret, nil); st != 400 {
		t.Errorf("no token: %d", st)
	}
	if _, out := intro("garbage", "billing-api", billingSecret, nil); out.Active {
		t.Errorf("garbage: %v", out)
	}

	// A user's tokens: the resource sees its access tokens, the client its refresh tokens.
	b := e.browser()
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid mcp:tools", resource: resourceURL}
	user := b.loginTokens(a)
	if _, out := intro(user.AccessToken, "billing-api", billingSecret, nil); out.Active {
		t.Errorf("billing saw a token for another resource: %v", out)
	}
	st, out = intro(user.AccessToken, "web", e.webCSec, nil)
	if !out.Active || out.GrantID == "" || out.Audience != resourceURL {
		t.Errorf("web, its access token: %d %+v", st, out)
	}
	rt := user.RefreshToken
	if _, out := intro(rt, "web", e.webCSec, nil); !out.Active || out.ClientID != "web" || out.Audience != resourceURL {
		t.Errorf("web, its refresh token: %v", out)
	}
	if _, out := intro(rt, "worker", workerSecret, nil); out.Active {
		t.Errorf("another client saw a refresh token: %v", out)
	}
	if _, out := intro(rt, "billing-api", billingSecret, nil); out.Active {
		t.Errorf("a resource saw a refresh token: %v", out)
	}
	// Disabling the user ends their tokens at once.
	u, _ := e.store.User(e.ctx(), atClaims(t, user.AccessToken).Subject)
	e.store.SetUserDisabled(e.ctx(), u.ID, true)
	if _, out := intro(user.AccessToken, "web", e.webCSec, nil); out.Active {
		t.Errorf("a disabled user's token is active: %v", out)
	}

	// Revoking a client-credentials token (it has no grant) ends it too.
	if st, _ := e.postForm("/revoke", url.Values{"token": {at}}, "worker", workerSecret, nil); st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	if _, out := intro(at, "billing-api", billingSecret, nil); out.Active {
		t.Errorf("a revoked token is active: %v", out)
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "token_revoked", 5); len(evs) != 1 {
		t.Errorf("revocation audit: %v", evs)
	}
	// The introspection endpoint accepts client assertions too.
	_, tok = e.requestToken(merge(url.Values{"grant_type": {"client_credentials"}, "resource": {billingURL}}, assertionForm(key.assertion(t, "jwt-worker", e.issuer, nil))), "", "")
	jat := tok.AccessToken
	if _, out := intro(jat, "", "", assertionForm(key.assertion(t, "jwt-worker", e.issuer+"/introspect", nil))); !out.Active {
		t.Errorf("introspect with an assertion: %v", out)
	}
}

func TestMachineDiscovery(t *testing.T) {
	e := newEnv(t)
	res, err := http.Get(e.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var doc metadata
	json.NewDecoder(res.Body).Decode(&doc)
	if doc.IntrospectionEndpoint != e.issuer+"/introspect" {
		t.Errorf("introspection_endpoint: %v", doc.IntrospectionEndpoint)
	}
	methods := doc.TokenEndpointAuthMethodsSupported
	if !contains(methods, "private_key_jwt") || contains(methods, "client_secret_jwt") || contains(methods, "tls_client_auth") {
		t.Errorf("auth methods: %v", methods)
	}
	if contains(doc.IntrospectionEndpointAuthMethodsSupported, "none") {
		t.Error("introspection advertises none")
	}
	for _, alg := range doc.TokenEndpointAuthSigningAlgValuesSupported {
		if strings.HasPrefix(alg, "HS") || alg == "none" {
			t.Errorf("assertion alg %s", alg)
		}
	}
	if !contains(doc.GrantTypesSupported, "client_credentials") || doc.CertificateBoundAccessTokens != nil {
		t.Errorf("grant types / mtls: %v %v", doc.GrantTypesSupported, doc.CertificateBoundAccessTokens)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- mTLS ---------------------------------------------------------------------------------

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{c, k}
}

// issue makes a client certificate; with ca nil it is self-signed.
func issue(t *testing.T, ca *testCA, subject pkix.Name, dns ...string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subject, DNSNames: dns, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	parent, signer := tpl, crypto.Signer(k)
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func pemOf(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func certHeader(c *x509.Certificate) map[string]string {
	return map[string]string{"X-Client-Cert": url.QueryEscape(pemOf(c))}
}

func TestMTLSClientAuth(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	os.WriteFile(caFile, []byte(pemOf(ca.cert)), 0o600)
	good, _ := issue(t, ca, pkix.Name{CommonName: "billing-worker", Organization: []string{"Example"}})
	wrongName, _ := issue(t, ca, pkix.Name{CommonName: "someone-else", Organization: []string{"Example"}})
	stranger, _ := issue(t, newTestCA(t), pkix.Name{CommonName: "billing-worker", Organization: []string{"Example"}})
	self, selfKey := issue(t, nil, pkix.Name{CommonName: "self"})
	selfJWKS, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &selfKey.PublicKey, KeyID: "self"}}})

	e := newEnv(t, "trusted_proxies: [127.0.0.1]\nmtls: {client_cert_header: X-Client-Cert, ca_file: "+caFile+"}\n",
		"resources+:\n  - {url: "+billingURL+", scopes: [billing:read], access: {any_user: true}, introspection: {client_id: billing-api, secret_hash: \""+config.HashSecret(billingSecret)+"\"}}\n",
		"clients+:\n"+`  - client_id: pki-worker
    grant_types: [client_credentials]
    tls_client_auth_subject_dn: "O=Example, cn=billing-worker"
    scopes: [billing:read]
    resources: [`+billingURL+`]
  - client_id: self-worker
    grant_types: [client_credentials]
    token_endpoint_auth_method: self_signed_tls_client_auth
    jwks: `+string(selfJWKS)+`
    tls_client_certificate_bound_access_tokens: true
    scopes: [billing:read]
    resources: [`+billingURL+`]
`)
	cc := func(id string) url.Values { return url.Values{"grant_type": {"client_credentials"}, "client_id": {id}} }

	if st, out := e.postForm("/token", cc("pki-worker"), "", "", certHeader(good)); st != 200 {
		t.Fatalf("tls_client_auth: %d %v", st, out)
	}
	// The same certificate in the other forms proxies send.
	for name, v := range map[string]string{
		"RFC 9440":    ":" + base64.StdEncoding.EncodeToString(good.Raw) + ":",
		"Envoy XFCC":  `Hash=abc;Cert="` + url.QueryEscape(pemOf(good)) + `";Subject="CN=billing-worker,O=Example"`,
		"PEM, spaces": strings.ReplaceAll(strings.TrimSpace(pemOf(good)), "\n", " "),
		"base64 DER":  base64.StdEncoding.EncodeToString(good.Raw),
		"nginx":       url.PathEscape(pemOf(good)),
	} {
		if st, out := e.postForm("/token", cc("pki-worker"), "", "", map[string]string{"X-Client-Cert": v}); st != 200 {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	for name, hdr := range map[string]map[string]string{
		"no certificate":   nil,
		"another name":     certHeader(wrongName),
		"another CA":       certHeader(stranger),
		"self-signed":      certHeader(self),
		"garbage":          {"X-Client-Cert": "garbage"},
		"two certificates": {"X-Client-Cert": url.QueryEscape(pemOf(good) + pemOf(good))},
	} {
		if st, out := e.postForm("/token", cc("pki-worker"), "", "", hdr); st != 401 || out.Error != "invalid_client" {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}

	// Self-signed: the certificate's key is one the client registered, and its tokens are
	// bound to the certificate.
	st, res := e.postForm("/token", cc("self-worker"), "", "", certHeader(self))
	if st != 200 {
		t.Fatalf("self_signed_tls_client_auth: %d %v", st, res)
	}
	tok := as[tokenReply](res)
	sum := sha256.Sum256(self.Raw)
	thumb := base64.RawURLEncoding.EncodeToString(sum[:])
	c := atClaims(t, tok.AccessToken)
	if c.Cnf == nil || c.Cnf.X5tS256 != thumb {
		t.Errorf("cnf: %v", c.Cnf)
	}
	if _, out := e.introspect(tok.AccessToken, "billing-api", billingSecret); !out.Active || out.Cnf == nil || out.Cnf.X5tS256 != thumb {
		t.Errorf("introspection of a bound token: %+v", out)
	}
	if st, _ := e.postForm("/token", cc("self-worker"), "", "", certHeader(good)); st != 401 {
		t.Errorf("self-signed client with another key: %d", st)
	}

	// The discovery document lists the methods now that certificates can arrive.
	_, disc := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	doc := as[metadata](disc)
	m := doc.TokenEndpointAuthMethodsSupported
	if !contains(m, "tls_client_auth") || !contains(m, "self_signed_tls_client_auth") || doc.CertificateBoundAccessTokens == nil || !*doc.CertificateBoundAccessTokens {
		t.Errorf("discovery: %v %v", m, doc.CertificateBoundAccessTokens)
	}
}

// The certificate header counts only from a trusted proxy.
func TestMTLSHeaderNeedsTrustedProxy(t *testing.T) {
	self, selfKey := issue(t, nil, pkix.Name{CommonName: "self"})
	selfJWKS, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &selfKey.PublicKey}}})
	e := newEnv(t, "trusted_proxies: [10.9.9.9]\nmtls: {client_cert_header: X-Client-Cert}\n",
		"resources+:\n  - {url: "+billingURL+", scopes: [billing:read], access: {any_user: true}}\n",
		"clients+:\n  - {client_id: self-worker, grant_types: [client_credentials], token_endpoint_auth_method: self_signed_tls_client_auth, jwks: "+string(selfJWKS)+", resources: ["+billingURL+"]}\n")
	if st, _ := e.postForm("/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"self-worker"}}, "", "", certHeader(self)); st != 401 {
		t.Errorf("a certificate header from an untrusted peer was used: %d", st)
	}
}

func TestParseCertHeaderRefuses(t *testing.T) {
	for _, v := range []string{"", ":not base64:", `Cert="a";Cert="b"`, "-----BEGIN CERTIFICATE-----abc", "%zz"} {
		if _, err := parseCertHeader(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if normalizeDN("cn = a , O=b\\,c") != normalizeDN("CN=a,O=b\\,c") {
		t.Error("DN normalisation")
	}
}

// Registered and metadata-document clients can use private_key_jwt with keys they publish.
func TestPrivateKeyJWTRegisteredClients(t *testing.T) {
	key := newClientKey(t, "r1")
	e := newEnv(t, "dcr: {enabled: true, redirect_hosts: [claude.ai]}\n")
	reg := func(body string) (int, dcrResponse) {
		res, err := http.Post(e.issuer+"/register", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out dcrResponse
		json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	st, out := reg(`{"redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks":` + key.jwks(t) + `}`)
	if st != 201 || out.ClientSecret != "" {
		t.Fatalf("register: %d %+v", st, out)
	}
	id := out.ClientID
	revoke := func(a string) int {
		st, _ := e.postForm("/revoke", merge(url.Values{"token": {"x"}}, assertionForm(a)), "", "", nil)
		return st
	}
	if st := revoke(key.assertion(t, id, e.issuer, nil)); st != 200 {
		t.Errorf("revoke with an assertion: %d", st)
	}
	if st := revoke(newClientKey(t, "r1").assertion(t, id, e.issuer, nil)); st != 401 {
		t.Errorf("revoke with the wrong key: %d", st)
	}
	for name, body := range map[string]string{
		"jwks_uri":    `{"redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://claude.ai/jwks"}`,
		"no keys":     `{"redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"private_key_jwt"}`,
		"secret jwt":  `{"redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"client_secret_jwt"}`,
		"jwks unused": `{"redirect_uris":["https://claude.ai/cb"],"jwks":` + key.jwks(t) + `}`,
	} {
		if st, _ := reg(body); st != 400 {
			t.Errorf("%s: registered (%d)", name, st)
		}
	}

	// A metadata document with its keys at a jwks_uri on its own host.
	doc := "https://claude.ai/oauth/confidential-client"
	e.cimd.docs[doc] = `{"client_id":"` + doc + `","client_name":"Confidential","redirect_uris":["https://claude.ai/cb"],
		"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://claude.ai/oauth/jwks.json"}`
	e.jwks.docs["https://claude.ai/oauth/jwks.json"] = key.jwks(t)
	if st := revoke(key.assertion(t, doc, e.issuer, nil)); st != 200 {
		t.Errorf("CIMD client with an assertion: %d", st)
	}
	if st, _ := e.postForm("/revoke", url.Values{"token": {"x"}, "client_id": {doc}}, "", "", nil); st != 401 {
		t.Errorf("CIMD private_key_jwt client without an assertion: %d", st)
	}
	bad := "https://claude.ai/oauth/elsewhere-keys"
	e.cimd.docs[bad] = `{"client_id":"` + bad + `","client_name":"Bad","redirect_uris":["https://claude.ai/cb"],
		"token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://keys.example.com/jwks.json"}`
	if st := revoke(key.assertion(t, bad, e.issuer, nil)); st != 401 {
		t.Errorf("CIMD client with keys on another host: %d", st)
	}
}

func TestClientTokensAndUserinfo(t *testing.T) {
	key := newClientKey(t, "k1")
	e := newEnv(t, machineYAML(key, t)...)
	_, tok := e.requestToken(url.Values{"grant_type": {"client_credentials"}}, "worker", workerSecret)
	req, _ := http.NewRequestWithContext(context.Background(), "GET", e.issuer+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Errorf("userinfo with a client token: %d", res.StatusCode)
	}
}
