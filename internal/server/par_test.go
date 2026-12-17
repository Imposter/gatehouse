package server

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// Pushed authorization requests (RFC 9126), request objects (RFC 9101) and JARM.

// pushForm is the form a client pushes for a.
func (e *env) pushForm(a *authReq) url.Values {
	u, _ := url.Parse(e.authorizeURL(a))
	return u.Query()
}

// push sends a pushed authorization request as client a.clientID (web with its secret).
func (e *env) push(form url.Values, hdr http.Header) (int, oauthResp) {
	e.t.Helper()
	user, pass := "", ""
	if form.Get("client_id") == "web" {
		user, pass = "web", e.webCSec
	}
	st, out, _ := e.call("POST", "/par", form, user, pass, hdr)
	return st, out
}

// pageOrError is where an authorization request ends at once: "page:<code>" for
// Gatehouse's error page, the error a redirect carries, or the redirect's URL.
func (b *browser) pageOrError(u string) (string, *url.URL) {
	b.e.t.Helper()
	res := b.get(u)
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Path == "/ui/error" {
		return "page:" + loc.Query().Get("code"), loc
	}
	return loc.Query().Get("error"), loc
}

func TestPushedAuthorizationRequests(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid email", nonce: "n-1"}
	st, out := e.push(e.pushForm(a), nil)
	if st != 201 || !strings.HasPrefix(out.RequestURI, "urn:ietf:params:oauth:request_uri:") || out.ExpiresIn != 60 {
		t.Fatalf("push: %d %+v", st, out)
	}
	// Only client_id and request_uri go to /authorize; other parameters there don't count.
	authz := e.issuer + "/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {out.RequestURI}, "scope": {"openid admin:all"}, "state": {"other"}}.Encode()
	b := e.browser()
	code := e.codeFrom(b.follow(authz), a)
	st, tok := e.redeemCode(a, code)
	if st != 200 || idtClaims(t, tok.IDToken).Nonce != "n-1" || tok.Scope != "openid email" {
		t.Fatalf("token: %d %v", st, tok)
	}
	// A request_uri works once.
	if got, _ := b.pageOrError(authz); got != "page:expired" {
		t.Errorf("request_uri used twice: %s", got)
	}
	// And only for the client that pushed it.
	_, out = e.push(e.pushForm(a), nil)
	if got, _ := b.pageOrError(e.issuer + "/authorize?" + url.Values{"client_id": {"spa"}, "request_uri": {out.RequestURI}}.Encode()); got != "page:expired" {
		t.Errorf("another client's request_uri: %s", got)
	}
	// ... which didn't use it up.
	if code := e.codeFrom(b.follow(e.issuer+"/authorize?"+url.Values{"client_id": {"web"}, "request_uri": {out.RequestURI}}.Encode()), a); code == "" {
		t.Error("no code")
	}
	// Not after it expires.
	_, out = e.push(e.pushForm(a), nil)
	execDB(t, e, `UPDATE challenges SET expires_at = ? WHERE kind = 'par'`, time.Now().Unix()-1)
	if got, _ := b.pageOrError(e.issuer + "/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {out.RequestURI}}.Encode()); got != "page:expired" {
		t.Errorf("expired request_uri: %s", got)
	}
	// Request URIs that aren't Gatehouse's are never fetched.
	if got, _ := b.pageOrError(e.issuer + "/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {"https://app.example.com/request.jwt"}}.Encode()); got != "page:expired" {
		t.Errorf("external request_uri: %s", got)
	}
	// The pushed request is stored hashed.
	key := strings.TrimPrefix(out.RequestURI, parURNPrefix)
	if n := countRows(t, e, `SELECT COUNT(*) FROM challenges WHERE key = ?`, store.Hash(key)); n != 1 {
		t.Errorf("pushed request rows: %d", n)
	}

	// A public client pushes with its client_id alone (PKCE is still required).
	spa := &authReq{clientID: "spa", redirect: "https://spa.example.com/cb", resource: resourceURL}
	if st, out := e.push(e.pushForm(spa), nil); st != 201 {
		t.Errorf("public client push: %d %+v", st, out)
	}

	// Pushed requests are checked as /authorize would.
	for name, c := range map[string]struct {
		form url.Values
		want string
	}{
		"bad redirect":      {merge(e.pushForm(a), url.Values{"redirect_uri": {"https://evil.example.com/cb"}}), "invalid_request"},
		"no PKCE":           {merge(e.pushForm(a), url.Values{"code_challenge": {""}}), "invalid_request"},
		"unknown scope":     {merge(e.pushForm(a), url.Values{"scope": {"admin:all"}}), "invalid_scope"},
		"request_uri":       {merge(e.pushForm(a), url.Values{"request_uri": {out.RequestURI}}), "invalid_request"},
		"unsigned request":  {merge(e.pushForm(a), url.Values{"request": {"x.y.z"}}), "invalid_request_object"},
		"wrong secret":      {merge(e.pushForm(a), url.Values{"client_secret": {"nope"}, "client_id": {"x"}}), "invalid_client"},
		"unknown client":    {merge(e.pushForm(a), url.Values{"client_id": {"nope"}}), "invalid_client"},
		"bad response_mode": {merge(e.pushForm(a), url.Values{"response_mode": {"fragment"}}), "invalid_request"},
	} {
		if st, out := e.push(c.form, nil); st == 201 || out.Error != c.want {
			t.Errorf("%s: %d %+v", name, st, out)
		}
	}

	// A DPoP proof at PAR binds the code to its key; a dpop_jkt that doesn't match is refused.
	k := newDPoPKey(t)
	if st, out := e.push(merge(e.pushForm(a), url.Values{"dpop_jkt": {newDPoPKey(t).jkt(t)}}), dpopHdr(k.proof(t, "POST", e.issuer+"/par", nil))); st != 400 || out.Error != "invalid_dpop_proof" {
		t.Errorf("dpop_jkt and proof disagree: %d %+v", st, out)
	}
	_, out = e.push(e.pushForm(a), dpopHdr(k.proof(t, "POST", e.issuer+"/par", nil)))
	code = e.codeFrom(b.follow(e.issuer+"/authorize?"+url.Values{"client_id": {"web"}, "request_uri": {out.RequestURI}}.Encode()), a)
	if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, nil); st != 400 || out.Error != "invalid_grant" {
		t.Errorf("PAR-bound code without a proof: %d %+v", st, out)
	}
	if st, out, _ := e.call("POST", "/token", codeForm(a, code), "web", e.webCSec, dpopHdr(k.proof(t, "POST", e.issuer+"/token", nil))); st != 200 || out.TokenType != "DPoP" {
		t.Errorf("PAR-bound code with its key: %d %+v", st, out)
	}
}

func TestPARRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "clients+:\n"+`  - client_id: strict
    redirect_uris: [https://strict.example.com/cb]
    access: {any_user: true}
    first_party: true
    require_pushed_authorization_requests: true
`)
	b := e.browser()
	strict := &authReq{clientID: "strict", redirect: "https://strict.example.com/cb"}
	if got, _ := b.pageOrError(e.authorizeURL(strict)); got != "invalid_request" {
		t.Errorf("unpushed request of a PAR client: %s", got)
	}
	if got, _ := b.pageOrError(e.authorizeURL(&authReq{clientID: "web", redirect: webRedirect})); got != "" {
		t.Errorf("unpushed request of another client: %s", got)
	}
	_, out := e.push(e.pushForm(strict), nil)
	if code := e.codeFrom(b.follow(e.issuer+"/authorize?"+url.Values{"client_id": {"strict"}, "request_uri": {out.RequestURI}}.Encode()), strict); code == "" {
		t.Error("pushed request of a PAR client")
	}

	g := newEnv(t, "par: {required: true, request_uri_ttl: 30s}\n")
	if got, _ := g.browser().pageOrError(g.authorizeURL(&authReq{clientID: "web", redirect: webRedirect})); got != "invalid_request" {
		t.Errorf("unpushed request with par.required: %s", got)
	}
	if _, out := g.push(g.pushForm(&authReq{clientID: "web", redirect: webRedirect}), nil); out.ExpiresIn != 30 {
		t.Errorf("expires_in %d", out.ExpiresIn)
	}
	_, disc := fetchJSON(t, g.issuer+"/.well-known/openid-configuration", "")
	if doc := as[metadata](disc); !doc.RequirePAR || doc.PAREndpoint != g.issuer+"/par" {
		t.Errorf("discovery: %v", disc)
	}
}

// ---- request objects ------------------------------------------------------------------

// requestClaims are a test request object: its JWT claims and the parameters.
type requestClaims struct {
	jwt.Claims
	ClientID            string            `json:"client_id,omitempty"`
	ResponseType        string            `json:"response_type,omitempty"`
	ResponseMode        string            `json:"response_mode,omitempty"`
	RedirectURI         string            `json:"redirect_uri,omitempty"`
	Scope               string            `json:"scope,omitempty"`
	State               string            `json:"state,omitempty"`
	Nonce               string            `json:"nonce,omitempty"`
	CodeChallenge       string            `json:"code_challenge,omitempty"`
	CodeChallengeMethod string            `json:"code_challenge_method,omitempty"`
	MaxAge              any               `json:"max_age,omitempty"` // a number or a string
	RequestURI          string            `json:"request_uri,omitempty"`
	ACRValues           string            `json:"acr_values,omitempty"`
	ClaimsReq           *acrClaimsRequest `json:"claims,omitempty"`
}

const jarClient = "jar"

func jarYAML(k *clientKey, t *testing.T) string {
	return "clients+:\n" + `  - client_id: ` + jarClient + `
    redirect_uris: [https://jar.example.com/cb]
    access: {any_user: true}
    first_party: true
    jwks: ` + k.jwks(t) + `
    require_signed_request_object: true
`
}

// requestObject signs a request object for a (a jar client request); change edits it.
func (k *clientKey) requestObject(t *testing.T, e *env, a *authReq, change func(*requestClaims), alg ...jose.SignatureAlgorithm) string {
	t.Helper()
	if a.verifier == "" {
		a.verifier, _ = pkce()
	}
	if a.state == "" {
		a.state = "st-" + store.NewID()
	}
	sum := sha256.Sum256([]byte(a.verifier))
	now := time.Now()
	c := requestClaims{
		Claims: jwt.Claims{Issuer: a.clientID, Audience: jwt.Audience{e.issuer}, Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			NotBefore: jwt.NewNumericDate(now), IssuedAt: jwt.NewNumericDate(now), ID: store.NewID()},
		ClientID: a.clientID, ResponseType: "code", RedirectURI: a.redirect, Scope: a.scope, State: a.state, Nonce: a.nonce,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256",
	}
	if change != nil {
		change(&c)
	}
	sa := jose.ES256
	if len(alg) > 0 {
		sa = alg[0]
	}
	var key any = k.priv
	if sa == jose.HS256 {
		key = []byte("0123456789abcdef0123456789abcdef")
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: sa, Key: key}, (&jose.SignerOptions{}).WithType(requestObjectTyp).WithHeader("kid", k.kid))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestRequestObjects(t *testing.T) {
	t.Parallel()
	k := newClientKey(t, "jar-1")
	e := newEnv(t, jarYAML(k, t))
	b := e.browser()
	a := &authReq{clientID: jarClient, redirect: "https://jar.example.com/cb", scope: "openid", nonce: "n-jar"}
	authz := func(req string, extra url.Values) string {
		return e.issuer + "/authorize?" + merge(url.Values{"client_id": {jarClient}, "request": {req}}, extra).Encode()
	}
	// Only the request object's parameters count.
	code := e.codeFrom(b.follow(authz(k.requestObject(t, e, a, func(c *requestClaims) { c.MaxAge = 3600 }), url.Values{"scope": {"openid email"}, "state": {"outer"}})), a)
	st, tok, _ := e.call("POST", "/token", merge(codeForm(a, code), assertionForm(k.assertion(t, jarClient, e.issuer, nil))), "", "", nil)
	if st != 200 || idtClaims(t, tok.IDToken).Nonce != "n-jar" || atClaims(t, tok.AccessToken).Scope != "openid" {
		t.Fatalf("token: %d %+v", st, tok)
	}
	// The client must sign its requests.
	if got, _ := b.pageOrError(e.authorizeURL(&authReq{clientID: jarClient, redirect: "https://jar.example.com/cb"})); got != "invalid_request" {
		t.Errorf("unsigned request: %s", got)
	}

	other := newClientKey(t, "jar-1")
	ro := k.requestObject(t, e, a, nil)
	if got, _ := b.pageOrError(authz(ro, nil)); got != "" {
		t.Errorf("first use: %s", got)
	}
	parts := strings.Split(ro, ".")
	for name, req := range map[string]string{
		"replayed jti":    ro,
		"another key":     other.requestObject(t, e, a, nil),
		"wrong iss":       k.requestObject(t, e, a, func(c *requestClaims) { c.Issuer = "web" }),
		"wrong client_id": k.requestObject(t, e, a, func(c *requestClaims) { c.ClientID = "web" }),
		"wrong aud":       k.requestObject(t, e, a, func(c *requestClaims) { c.Audience = jwt.Audience{e.issuer + "/token"} }),
		"two auds":        k.requestObject(t, e, a, func(c *requestClaims) { c.Audience = jwt.Audience{e.issuer, "https://other.example.com"} }),
		"no aud":          k.requestObject(t, e, a, func(c *requestClaims) { c.Audience = nil }),
		"expired":         k.requestObject(t, e, a, func(c *requestClaims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Minute)) }),
		"no exp":          k.requestObject(t, e, a, func(c *requestClaims) { c.Expiry = nil }),
		"long-lived":      k.requestObject(t, e, a, func(c *requestClaims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(time.Hour)) }),
		"future nbf":      k.requestObject(t, e, a, func(c *requestClaims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour)) }),
		"request_uri in":  k.requestObject(t, e, a, func(c *requestClaims) { c.RequestURI = "urn:x" }),
		"HS256":           k.requestObject(t, e, a, nil, jose.HS256),
		"alg none":        base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".",
		"encrypted":       "a.b.c.d.e",
		"tampered":        parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"jar"}`)) + "." + parts[2],
	} {
		if got, _ := b.pageOrError(authz(req, nil)); got != "page:invalid_request" {
			t.Errorf("%s: %s", name, got)
		}
	}
	// A request object with a request_uri, or at a client without keys, isn't accepted.
	if got, _ := b.pageOrError(authz(k.requestObject(t, e, a, nil), url.Values{"request_uri": {"urn:ietf:params:oauth:request_uri:x"}})); got != "page:invalid_request" {
		t.Errorf("request and request_uri: %s", got)
	}

	// Pushed: the request object goes to /par.
	auth := func() url.Values { return assertionForm(k.assertion(t, jarClient, e.issuer+"/par", nil)) }
	form := merge(auth(), url.Values{"client_id": {jarClient}, "request": {k.requestObject(t, e, a, nil)}})
	st, out, _ := e.call("POST", "/par", form, "", "", nil)
	if st != 201 {
		t.Fatalf("push a request object: %d %+v", st, out)
	}
	if code := e.codeFrom(b.follow(e.issuer+"/authorize?"+url.Values{"client_id": {jarClient}, "request_uri": {out.RequestURI}}.Encode()), a); code == "" {
		t.Error("no code")
	}
	if st, out, _ := e.call("POST", "/par", merge(auth(), url.Values{"client_id": {jarClient}, "request": {other.requestObject(t, e, a, nil)}}), "", "", nil); st != 400 || out.Error != "invalid_request_object" {
		t.Errorf("push a request object signed with another key: %d %+v", st, out)
	}
	if st, out, _ := e.call("POST", "/par", merge(auth(), e.pushForm(a)), "", "", nil); st != 400 || out.Error != "invalid_request" {
		t.Errorf("push an unsigned request of a client that must sign: %d %+v", st, out)
	}

	_, disc := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	if doc := as[metadata](disc); !doc.RequestParameterSupported || doc.RequestURIParameterSupported == nil || *doc.RequestURIParameterSupported ||
		len(doc.RequestObjectSigningAlgValuesSupported) == 0 {
		t.Errorf("discovery: %v", disc)
	}
}

// ---- JARM ------------------------------------------------------------------------------

func TestJARM(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	for _, mode := range []string{"jwt", "query.jwt"} {
		a := &authReq{clientID: "web", redirect: webRedirect, scope: "openid", extra: url.Values{"response_mode": {mode}}}
		u := b.follow(e.authorizeURL(a))
		q := u.Query()
		if len(q) != 1 || q.Get("response") == "" {
			t.Fatalf("%s: response %s", mode, u)
		}
		var c jarmClaims
		if err := e.keys.Verify(q.Get("response"), keys.TypID, &c); err != nil {
			t.Fatal(err)
		}
		now := time.Now().Unix()
		if c.Issuer != e.issuer || c.Audience != "web" || c.State != a.state || c.Code == "" || c.Expiry < now || c.Expiry > now+300 {
			t.Errorf("%s: claims %+v", mode, c)
		}
		if st, _ := e.redeemCode(a, c.Code); st != 200 {
			t.Errorf("%s: code from the response: %d", mode, st)
		}
	}
	// Errors once the client is known are signed too.
	a := &authReq{clientID: "web", redirect: webRedirect, prompt: "none", extra: url.Values{"response_mode": {"jwt"}}}
	u := e.browser().follow(e.authorizeURL(a))
	var c jarmClaims
	if err := e.keys.Verify(u.Query().Get("response"), keys.TypID, &c); err != nil || c.Error != "login_required" || c.State != a.state {
		t.Errorf("error response: %v %+v", err, c)
	}
	a = &authReq{clientID: "web", redirect: webRedirect, scope: "admin:all", extra: url.Values{"response_mode": {"jwt"}}}
	u = e.browser().follow(e.authorizeURL(a))
	if err := e.keys.Verify(u.Query().Get("response"), keys.TypID, &c); err != nil || c.Error != "invalid_scope" {
		t.Errorf("invalid_scope response: %v %+v", err, c)
	}
	// An unknown mode gets a plain error.
	if got, _ := b.pageOrError(e.authorizeURL(&authReq{clientID: "web", redirect: webRedirect, extra: url.Values{"response_mode": {"form_post"}}})); got != "invalid_request" {
		t.Errorf("form_post: %s", got)
	}
	_, disc := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	if doc := as[metadata](disc); len(doc.ResponseModesSupported) < 2 || doc.ResponseModesSupported[1] != "query.jwt" ||
		len(doc.AuthorizationSigningAlgValuesSupported) == 0 || !doc.AuthorizationResponseISSParameterSupported || len(doc.DPoPSigningAlgValuesSupported) == 0 {
		t.Errorf("discovery: %v", disc)
	}
}
