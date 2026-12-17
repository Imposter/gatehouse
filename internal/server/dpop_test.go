package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/dpop"
	"github.com/Imposter/gatehouse/internal/store"
)

// DPoP (RFC 9449): proofs at the token endpoint, bound access and refresh tokens, codes
// bound with dpop_jkt, userinfo with the DPoP scheme, and server nonces.

type dpopKey struct{ priv *ecdsa.PrivateKey }

func newDPoPKey(t *testing.T) *dpopKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &dpopKey{k}
}

func (k *dpopKey) jkt(t *testing.T) string {
	t.Helper()
	s, err := dpop.Thumbprint(jose.JSONWebKey{Key: &k.priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type proofClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	ATH   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

// proof signs a DPoP proof for method and URL; change edits the claims first.
func (k *dpopKey) proof(t *testing.T, method, u string, change func(*proofClaims)) string {
	t.Helper()
	c := proofClaims{JTI: store.NewID(), HTM: method, HTU: u, IAT: time.Now().Unix()}
	if change != nil {
		change(&c)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv}, (&jose.SignerOptions{EmbedJWK: true}).WithType(dpop.Typ))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// oauthResp is a token, PAR or error response.
type oauthResp struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	RefreshToken     string `json:"refresh_token"`
	IDToken          string `json:"id_token"`
	RequestURI       string `json:"request_uri"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type accessCnf struct {
	Cnf struct {
		JKT     string `json:"jkt"`
		X5tS256 string `json:"x5t#S256"`
	} `json:"cnf"`
}

func cnfOf(t *testing.T, tok string) accessCnf {
	t.Helper()
	var c accessCnf
	raw, _ := json.Marshal(claims(t, tok))
	json.Unmarshal(raw, &c)
	return c
}

// call sends a request with optional Basic credentials and headers and decodes the JSON
// answer.
func (e *env) call(method, path string, form url.Values, user, pass string, hdr http.Header) (int, oauthResp, http.Header) {
	e.t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, e.issuer+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out oauthResp
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out, res.Header
}

func dpopHdr(proof string) http.Header { return http.Header{"Dpop": {proof}} }

// codeFor runs an authorization request through sign-in and returns the code.
func (b *browser) codeFor(a *authReq) string {
	b.e.t.Helper()
	u := b.follow(b.e.authorizeURL(a))
	if u.Path == "/ui/consent" {
		u = b.consent(u, "allow", false)
	}
	return b.e.codeFrom(u, a)
}

func codeForm(a *authReq, code string) url.Values {
	f := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {a.redirect}, "code_verifier": {a.verifier}}
	if a.resource != "" {
		f.Set("resource", a.resource)
	}
	if a.clientID != "web" {
		f.Set("client_id", a.clientID)
	}
	return f
}

func TestDPoPConfidentialClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email"}
	code := e.browser().codeFor(a)
	st, tok, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(k.proof(t, "POST", tokenURL, nil)))
	if st != 200 || tok.TokenType != "DPoP" {
		t.Fatalf("token: %d %+v", st, tok)
	}
	if c := cnfOf(t, tok.AccessToken); c.Cnf.JKT != k.jkt(t) || c.Cnf.X5tS256 != "" {
		t.Errorf("cnf %+v", c)
	}

	// userinfo: the DPoP scheme with a proof of the key, for this request and token.
	uiURL := e.issuer + "/userinfo"
	userinfo := func(scheme, proof string) (int, http.Header) {
		h := http.Header{"Authorization": {scheme + " " + tok.AccessToken}}
		if proof != "" {
			h.Set("DPoP", proof)
		}
		st, _, hdr := e.call("GET", "/userinfo", nil, "", "", h)
		return st, hdr
	}
	ath := func(c *proofClaims) { c.ATH = dpop.TokenHash(tok.AccessToken) }
	good := k.proof(t, "GET", uiURL, ath)
	if st, _ := userinfo("DPoP", good); st != 200 {
		t.Errorf("userinfo with a proof: %d", st)
	}
	if st, _ := userinfo("DPoP", good); st != 401 {
		t.Errorf("replayed proof: %d", st)
	}
	if st, hdr := userinfo("Bearer", ""); st != 401 || !strings.HasPrefix(hdr.Get("WWW-Authenticate"), "DPoP ") {
		t.Errorf("bound token as a bearer token: %d %v", st, hdr)
	}
	if st, _ := userinfo("DPoP", ""); st != 401 {
		t.Errorf("no proof: %d", st)
	}
	other := newDPoPKey(t)
	for name, p := range map[string]string{
		"another key": other.proof(t, "GET", uiURL, ath),
		"no ath":      k.proof(t, "GET", uiURL, nil),
		"wrong ath":   k.proof(t, "GET", uiURL, func(c *proofClaims) { c.ATH = dpop.TokenHash("other") }),
		"htu":         k.proof(t, "GET", e.issuer+"/token", ath),
		"htm":         k.proof(t, "POST", uiURL, ath),
		"expired":     k.proof(t, "GET", uiURL, func(c *proofClaims) { ath(c); c.IAT = time.Now().Add(-time.Hour).Unix() }),
	} {
		if st, hdr := userinfo("DPoP", p); st != 401 || !strings.Contains(hdr.Get("WWW-Authenticate"), "invalid_dpop_proof") {
			t.Errorf("%s: %d %v", name, st, hdr)
		}
	}

	// Introspection reports the binding.
	var intro struct {
		Active    bool   `json:"active"`
		TokenType string `json:"token_type"`
		Cnf       struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	req, _ := http.NewRequest("POST", e.issuer+"/introspect", strings.NewReader(url.Values{"token": {tok.AccessToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("web", e.webCSec)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(res.Body).Decode(&intro)
	res.Body.Close()
	if !intro.Active || intro.TokenType != "DPoP" || intro.Cnf.JKT != k.jkt(t) {
		t.Errorf("introspection: %+v", intro)
	}

	// A confidential client's refresh token isn't bound to the key: it refreshes as a
	// bearer, or with another key.
	if st, out := e.refresh("web", tok.RefreshToken, ""); st != 200 || out["token_type"] != "Bearer" {
		t.Errorf("refresh without DPoP: %d %v", st, out)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM grants WHERE dpop_jkt <> ''`); n != 0 {
		t.Errorf("a confidential client's grant was bound: %d", n)
	}

	// A proof at the token endpoint is checked as at userinfo.
	code = e.browser().codeFor(a)
	for name, p := range map[string]string{
		"htu":     k.proof(t, "POST", e.issuer+"/userinfo", nil),
		"old":     k.proof(t, "POST", tokenURL, func(c *proofClaims) { c.IAT = time.Now().Add(-10 * time.Minute).Unix() }),
		"no jti":  k.proof(t, "POST", tokenURL, func(c *proofClaims) { c.JTI = "" }),
		"garbage": "x.y.z",
	} {
		if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(p)); st != 400 || out.Error != "invalid_dpop_proof" {
			t.Errorf("token with %s proof: %d %+v", name, st, out)
		}
	}
	two := http.Header{"Dpop": {k.proof(t, "POST", tokenURL, nil), k.proof(t, "POST", tokenURL, nil)}}
	if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, two); st != 400 || out.Error != "invalid_dpop_proof" {
		t.Errorf("two proofs: %d %+v", st, out)
	}
	p := k.proof(t, "POST", tokenURL, nil)
	if st, _, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(p)); st != 200 {
		t.Errorf("good proof: %d", st)
	}
	st, out, _ := e.call("POST", "/token", codeForm(a, e.browser().codeFor(a)), "web", e.webCSec, dpopHdr(p))
	if st != 400 || out.Error != "invalid_dpop_proof" || !strings.Contains(out.ErrorDescription, "already used") {
		t.Errorf("replayed token proof: %d %+v", st, out)
	}
}

func TestDPoPPublicClientRefreshBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	a := &authReq{clientID: "spa", redirect: "https://spa.example.com/cb", scope: "offline_access", resource: resourceURL}
	b := e.browser()
	code := b.codeFor(a)
	st, tok, _ := e.call("POST", "/token", codeForm(a, code), "", "", dpopHdr(k.proof(t, "POST", tokenURL, nil)))
	if st != 200 || tok.TokenType != "DPoP" || tok.RefreshToken == "" {
		t.Fatalf("token: %d %+v", st, tok)
	}
	if n := countRows(t, e, `SELECT COUNT(*) FROM grants WHERE dpop_jkt = ?`, k.jkt(t)); n != 1 {
		t.Errorf("grant not bound: %d", n)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa"}, "refresh_token": {tok.RefreshToken}}
	if st, out, _ := e.call("POST", "/token", refresh, "", "", nil); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("bound refresh token without a proof: %d %+v", st, out)
	}
	if st, out, _ := e.call("POST", "/token", refresh, "", "", dpopHdr(newDPoPKey(t).proof(t, "POST", tokenURL, nil))); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("bound refresh token with another key: %d %+v", st, out)
	}
	st, next, _ := e.call("POST", "/token", refresh, "", "", dpopHdr(k.proof(t, "POST", tokenURL, nil)))
	if st != 200 || next.TokenType != "DPoP" || cnfOf(t, next.AccessToken).Cnf.JKT != k.jkt(t) {
		t.Errorf("refresh with the key: %d %+v", st, next)
	}
	// The failed attempts didn't use up the token (nor count as a replay): the rotation did.
	if n := countRows(t, e, `SELECT COUNT(*) FROM grants WHERE revoked_at IS NOT NULL`); n != 0 {
		t.Errorf("grant revoked: %d", n)
	}
}

func TestDPoPBindsCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid", extra: url.Values{"dpop_jkt": {k.jkt(t)}}}
	code := e.browser().codeFor(a)
	if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, nil); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("bound code without a proof: %d %+v", st, out)
	}
	if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(newDPoPKey(t).proof(t, "POST", tokenURL, nil))); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("bound code with another key: %d %+v", st, out)
	}
	if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(k.proof(t, "POST", tokenURL, nil))); st != 200 || out.TokenType != "DPoP" {
		t.Errorf("bound code with its key: %d %+v", st, out)
	}
	// A malformed dpop_jkt is refused at /authorize.
	bad := &authReq{clientID: "web", redirect: webRedirect, extra: url.Values{"dpop_jkt": {"short"}}}
	loc, _ := url.Parse(e.browser().get(e.authorizeURL(bad)).Header.Get("Location"))
	if loc.Query().Get("error") != "invalid_request" {
		t.Errorf("malformed dpop_jkt: %s", loc)
	}
}

func TestDPoPRequiredAndOtherGrants(t *testing.T) {
	t.Parallel()
	jwtKey := newClientKey(t, "k1")
	e := newEnv(t, append(machineYAML(jwtKey, t), deviceYAML(), "clients+:\n"+`  - client_id: dpop-worker
    secret_hash: "`+config.HashSecret(workerSecret)+`"
    grant_types: [client_credentials]
    scopes: [billing:read]
    resources: [`+billingURL+`]
    dpop_bound_access_tokens: true
`)...)
	k := newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	cc := url.Values{"grant_type": {"client_credentials"}}
	if st, out, _ := e.call("POST", "/token", cc, "dpop-worker", workerSecret, nil); st != 400 || out.Error != "invalid_dpop_proof" {
		t.Errorf("required DPoP without a proof: %d %+v", st, out)
	}
	st, out, _ := e.call("POST", "/token", cc, "dpop-worker", workerSecret, dpopHdr(k.proof(t, "POST", tokenURL, nil)))
	if st != 200 || out.TokenType != "DPoP" || cnfOf(t, out.AccessToken).Cnf.JKT != k.jkt(t) {
		t.Errorf("client credentials with DPoP: %d %+v", st, out)
	}
	// Other clients may send a proof or not.
	if st, out, _ := e.call("POST", "/token", cc, "worker", workerSecret, nil); st != 200 || out.TokenType != "Bearer" {
		t.Errorf("client credentials without DPoP: %d %+v", st, out)
	}

	// The device grant: a public device's refresh tokens are bound to its key.
	d := e.startDevice("tv", url.Values{"scope": {"openid"}})
	e.browser().approveDevice(d.UserCode, "allow")
	e.pollReady()
	poll := deviceGrant(url.Values{"client_id": {"tv"}, "device_code": {d.DeviceCode}})
	st, dt, _ := e.call("POST", "/token", poll, "", "", dpopHdr(k.proof(t, "POST", tokenURL, nil)))
	if st != 200 || dt.TokenType != "DPoP" || dt.RefreshToken == "" {
		t.Fatalf("device token: %d %+v", st, dt)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"tv"}, "refresh_token": {dt.RefreshToken}}
	if st, out, _ := e.call("POST", "/token", refresh, "", "", nil); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("device refresh without a proof: %d %+v", st, out)
	}
}

func TestDPoPNonces(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "dpop: {require_nonce: true}\n")
	k := newDPoPKey(t)
	tokenURL := e.issuer + "/token"
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid"}
	code := e.browser().codeFor(a)
	st, out, hdr := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(k.proof(t, "POST", tokenURL, nil)))
	nonce := hdr.Get("DPoP-Nonce")
	if st != 400 || out.Error != "use_dpop_nonce" || nonce == "" {
		t.Fatalf("proof without a nonce: %d %+v %q", st, out, nonce)
	}
	withNonce := func(n string) func(*proofClaims) { return func(c *proofClaims) { c.Nonce = n } }
	if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(k.proof(t, "POST", tokenURL, withNonce("made-up")))); st != 400 || out.Error != "use_dpop_nonce" {
		t.Errorf("made-up nonce: %d %+v", st, out)
	}
	// Another realm's (another issuer's) nonce isn't this one's.
	other := newEnv(t, "dpop: {require_nonce: true}\n")
	oa := &authReq{clientID: "web", redirect: webRedirect}
	_, _, ohdr := other.call("POST", "/token", codeForm(oa, other.browser().codeFor(oa)), "web", other.webCSec, dpopHdr(k.proof(t, "POST", other.issuer+"/token", nil)))
	if on := ohdr.Get("DPoP-Nonce"); on == "" {
		t.Error("no nonce from the other server")
	} else if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(k.proof(t, "POST", tokenURL, withNonce(on)))); st != 400 || out.Error != "use_dpop_nonce" {
		t.Errorf("another server's nonce: %d %+v", st, out)
	}
	st, tok, hdr := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(k.proof(t, "POST", tokenURL, withNonce(nonce))))
	if st != 200 || tok.TokenType != "DPoP" || hdr.Get("DPoP-Nonce") == "" {
		t.Fatalf("proof with the nonce: %d %+v", st, tok)
	}
	// userinfo asks for a nonce the same way.
	ui := e.issuer + "/userinfo"
	ath := dpop.TokenHash(tok.AccessToken)
	h := http.Header{"Authorization": {"DPoP " + tok.AccessToken}, "Dpop": {k.proof(t, "GET", ui, func(c *proofClaims) { c.ATH = ath })}}
	st, _, hdr = e.call("GET", "/userinfo", nil, "", "", h)
	if st != 401 || !strings.Contains(hdr.Get("WWW-Authenticate"), "use_dpop_nonce") || hdr.Get("DPoP-Nonce") == "" {
		t.Errorf("userinfo without a nonce: %d %v", st, hdr)
	}
	h.Set("Dpop", k.proof(t, "GET", ui, func(c *proofClaims) { c.ATH, c.Nonce = ath, hdr.Get("DPoP-Nonce") }))
	if st, _, _ := e.call("GET", "/userinfo", nil, "", "", h); st != 200 {
		t.Errorf("userinfo with the nonce: %d", st)
	}
	// An expired nonce.
	e.gh.cfg.DPoP.NonceTTL = config.Duration(time.Nanosecond)
	time.Sleep(1100 * time.Millisecond)
	h.Set("Dpop", k.proof(t, "GET", ui, func(c *proofClaims) { c.ATH, c.Nonce = ath, hdr.Get("DPoP-Nonce") }))
	if st, _, _ := e.call("GET", "/userinfo", nil, "", "", h); st != 401 {
		t.Errorf("expired nonce: %d", st)
	}
}

// The htu is the public URL under the realm's issuer: its path counts, and the request's
// Host doesn't.
func TestDPoPIssuerPath(t *testing.T) {
	envs := newRealmsEnv(t, twoRealms)
	def, acme := envs["default"], envs["acme"]
	k := newDPoPKey(t)
	b := def.browser()
	b.fullLogin(&authReq{clientID: "web", redirect: webRedirect})
	ab := *b
	ab.e = acme
	a := &authReq{clientID: "web", redirect: webRedirect}
	code := ab.codeFor(a)
	for name, u := range map[string]string{
		"the other realm's": def.issuer + "/token",
		"another host":      strings.Replace(acme.issuer, "localhost", "127.0.0.1", 1) + "/token",
	} {
		if st, out, _ := acme.call("POST", "/token", codeForm(a, code), "web", acme.webCSec, dpopHdr(k.proof(t, "POST", u, nil))); st != 400 || out.Error != "invalid_dpop_proof" {
			t.Errorf("htu at %s token endpoint: %d %+v", name, st, out)
		}
	}
	if st, out, _ := acme.call("POST", "/token", codeForm(a, code), "web", acme.webCSec, dpopHdr(k.proof(t, "POST", acme.issuer+"/token", nil))); st != 200 || out.TokenType != "DPoP" {
		t.Errorf("htu under the realm's issuer: %d %+v", st, out)
	}
}
