package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/appattest"
	"github.com/Imposter/gatehouse/internal/appattest/attesttest"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// App attestation for in-app sign-in (attest.go). What the evidence itself must hold is tested
// in internal/appattest.

type fakeAttest struct {
	apple   *attesttest.Apple
	android *attesttest.Android
	status  *httptest.Server
	mu      sync.Mutex
	revoked string
	down    bool
}

func newFakeAttest(t *testing.T) *fakeAttest {
	f := &fakeAttest{apple: attesttest.NewApple(t), android: attesttest.NewAndroid(t)}
	f.status = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down {
			w.WriteHeader(500)
			return
		}
		io.WriteString(w, `{"entries": {"`+f.revoked+`": {"status": "REVOKED"}}}`)
	}))
	t.Cleanup(f.status.Close)
	return f
}

func (f *fakeAttest) roots() *AttestRoots {
	return &AttestRoots{Apple: f.apple.Roots(), Android: f.android.Roots()}
}

const (
	appleAppID = "ABCDE12345.com.example.app"
	androidPkg = "com.example.app"
)

var androidCert = strings.Repeat("ab", 32)

func attestationYAML(mode, more string) string {
	return "    attestation:\n      mode: " + mode + "\n      apple_app_ids: [" + appleAppID + "]\n      android_packages: [" + androidPkg +
		"]\n      android_certificates: [\"" + strings.ToUpper(strings.TrimSuffix(strings.Repeat("ab:", 32), ":")) + "\"]\n" + more
}

func (e *env) attestChallenge() string {
	e.t.Helper()
	st, out := e.postForm(attestationChallengePath, url.Values{}, "", "", nil)
	c := as[attestationChallenge](out).Challenge
	if st != 200 || c == "" {
		e.t.Fatalf("challenge: %d %v", st, out)
	}
	return c
}

// submit sends evidence with a proof from the app's key.
func (a *nativeApp) submit(req attestationRequest) (int, reply) {
	a.e.t.Helper()
	req.ClientID = a.id
	b, _ := json.Marshal(req)
	r, _ := http.NewRequest("POST", a.e.issuer+attestationPath, strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("DPoP", a.key.proof(a.e.t, "POST", a.e.issuer+attestationPath, nil))
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		a.e.t.Fatal(err)
	}
	return res.StatusCode, readReply(a.e.t, res)
}

// attested keeps the client attestation a submission got, for the app's next requests.
func (a *nativeApp) attested(st int, out reply) string {
	a.e.t.Helper()
	got := as[attestationReply](out)
	if st != 200 || got.ClientAttestation == "" || got.ExpiresIn != 3600 {
		a.e.t.Fatalf("not attested: %d %v", st, out)
	}
	a.hdr.Set(attestationHeader, got.ClientAttestation)
	return got.ClientAttestation
}

func appleHash(challenge string, key *dpopKey, t *testing.T) []byte {
	return clientDataHash(challenge, key.jkt(t))
}

func (a *nativeApp) attestApple(p *attesttest.AppleApp) (int, reply) {
	a.e.t.Helper()
	c := a.e.attestChallenge()
	return a.submit(attestationRequest{Platform: "apple", Challenge: c, KeyID: base64.StdEncoding.EncodeToString(p.KeyID()), Attestation: p.Attest(appleHash(c, a.key, a.e.t))})
}

func (a *nativeApp) attestAndroid(d *attesttest.AndroidDevice) (int, reply) {
	a.e.t.Helper()
	c := a.e.attestChallenge()
	return a.submit(attestationRequest{Platform: "android", Challenge: c, Certificates: d.Attest(&a.key.priv.PublicKey, []byte(c))})
}

// token sends a token request with the app's proof and headers.
func (a *nativeApp) token(form url.Values) (int, oauthResp) {
	a.e.t.Helper()
	h := a.hdr.Clone()
	h.Set("DPoP", a.key.proof(a.e.t, "POST", a.e.issuer+"/token", nil))
	st, out, _ := a.e.call("POST", "/token", form, "", "", h)
	return st, out
}

func TestAttestationSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("required", "")), accountsYAML)
	e.browser().signup("eve@example.com")
	uid := e.userID("eve@example.com")
	pw := []string{"auth_method", "password", "username", "eve@example.com", "password", strongPW}

	// Without one: to the browser, before a password is looked at.
	a := e.app()
	st, out := a.start(append([]string{"redirect_uri", appRedirect}, pw...)...)
	a.browserNeeded(st, out, "attestation")
	if out.RequestURI == "" {
		t.Error("no request to go on with")
	}

	for platform, attest := range map[string]func(*nativeApp) (int, reply){
		"apple": func(a *nativeApp) (int, reply) { return a.attestApple(e.attest.apple.App(appleAppID)) },
		"android": func(a *nativeApp) (int, reply) {
			return a.attestAndroid(e.attest.android.Device(androidPkg, androidCert, false))
		},
	} {
		a := e.app()
		jws := a.attested(attest(a))
		var claims clientAttestationClaims
		if err := e.keys.Verify(jws, keys.TypClientAttestation, &claims); err != nil || claims.Subject != "app" || claims.Issuer != e.issuer || !claims.Cnf.JWK.IsPublic() {
			t.Errorf("%s: %+v %v", platform, claims, err)
		}
		st, out := a.start()
		a.wants(st, out, stepSignIn, "")
		// It goes with every request.
		a.hdr.Del(attestationHeader)
		st, out = a.next(pw...)
		a.fails(st, out, 400, errInvalidAttestation)
		a.hdr.Set(attestationHeader, jws)
		st, out = a.next(pw...)
		if st != 200 {
			t.Fatalf("%s: %d %v", platform, st, out.raw)
		}
		code := fields("grant_type", "authorization_code", "client_id", "app", "code", out.Code, "code_verifier", a.verifier)
		bare := &nativeApp{e: e, id: "app", key: a.key, hdr: http.Header{}}
		if st, r := bare.token(code); st != 400 || r.Error != errInvalidAttestation {
			t.Errorf("%s: code without it: %d %+v", platform, st, r)
		}
		st2, tok := a.token(code)
		if st2 != 200 {
			t.Fatalf("%s: token %d %+v", platform, st2, tok)
		}
		refresh := fields("grant_type", "refresh_token", "client_id", "app", "refresh_token", tok.RefreshToken)
		if st, r := bare.token(refresh); st != 400 || r.Error != errInvalidAttestation {
			t.Errorf("%s: refresh without it: %d %+v", platform, st, r)
		}
		if st, r := a.token(refresh); st != 200 {
			t.Errorf("%s: refresh: %d %+v", platform, st, r)
		}
		if ev := e.lastAudit("login", uid); ev == nil || ev.Detail["attestation"] != "verified" {
			t.Errorf("%s: audit %+v", platform, ev)
		}
	}
	if evs, _ := e.store.AuditEvents(e.ctx(), "app_attested", 10); len(evs) != 2 || evs[0].ClientID != "app" {
		t.Errorf("audit %v", evs)
	}
	_, disc := fetchJSON(t, e.issuer+"/.well-known/openid-configuration", "")
	md := as[providerMetadata](disc)
	if md.ChallengeEndpoint != e.issuer+"/attestation-challenge" || !slices.Equal(md.ClientAttestationPoPMethods, []string{"dpop_combined", "none"}) || len(md.ClientAttestationAlgs) == 0 {
		t.Errorf("discovery %s", disc)
	}

	// A sign-in in the browser has nothing to attest, whatever the client.
	b := e.browser()
	b.passwordLogin("eve@example.com", strongPW)
	r := &authReq{clientID: "app", redirect: appRedirect, scope: "openid"}
	u := b.follow(e.authorizeURL(r))
	if st, tok := e.redeemCode(r, e.codeFrom(u, r)); st != 200 {
		t.Errorf("browser sign-in: %d %+v", st, tok)
	}
}

// A client attestation is for one key and one client, current, and Gatehouse's.
func TestAttestationChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("required", "")), "clients+:\n  - client_id: app3\n    redirect_uris: [\""+appRedirect+"\"]\n    access: {any_user: true}\n    first_party: true\n    in_app_sign_in: true\n"+attestationYAML("required", ""), accountsYAML)
	a := e.app()
	good := a.attested(a.attestApple(e.attest.apple.App(appleAppID)))

	thief := e.app()
	thief.hdr.Set(attestationHeader, good)
	st, out := thief.start()
	thief.fails(st, out, 400, errInvalidAttestation)
	other := *a
	other.id = "app3"
	st, out = other.start()
	other.fails(st, out, 400, errInvalidAttestation)

	sign := func(typ string, edit func(*clientAttestationClaims)) string {
		c := clientAttestationClaims{Issuer: e.issuer, Subject: "app", IssuedAt: time.Now().Unix(), Expiry: time.Now().Add(time.Hour).Unix()}
		c.Cnf.JWK = jose.JSONWebKey{Key: &a.key.priv.PublicKey}
		edit(&c)
		tok, err := e.keys.Sign(typ, c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	for name, c := range map[string]struct{ jwt, code string }{
		"expired":        {sign(keys.TypClientAttestation, func(c *clientAttestationClaims) { c.Expiry = time.Now().Add(-time.Minute).Unix() }), errFreshAttestation},
		"from tomorrow":  {sign(keys.TypClientAttestation, func(c *clientAttestationClaims) { c.IssuedAt += 86400 }), errInvalidAttestation},
		"another type":   {sign(keys.TypAccess, func(*clientAttestationClaims) {}), errInvalidAttestation},
		"another issuer": {sign(keys.TypClientAttestation, func(c *clientAttestationClaims) { c.Issuer = "https://evil.example.com" }), errInvalidAttestation},
		"tampered":       {good[:len(good)-6] + "AAAAAA", errInvalidAttestation},
		"parameters":     {good + ";a=1", errInvalidAttestation},
		"junk":           {"x", errInvalidAttestation},
	} {
		a.hdr.Set(attestationHeader, c.jwt)
		if st, out := a.start(); st != 400 || out.challengeError.Error != c.code {
			t.Errorf("%s: %d %v", name, st, out.raw)
		}
	}
	a.hdr[http.CanonicalHeaderKey(attestationHeader)] = []string{good, good}
	st, out = a.start()
	a.fails(st, out, 400, errInvalidAttestation)
	a.hdr.Set(attestationHeader, good)
	a.hdr.Set(attestationPoPHeader, "x")
	st, out = a.start()
	a.fails(st, out, 400, errInvalidAttestation)
	a.hdr.Del(attestationPoPHeader)
	st, out = a.start()
	a.wants(st, out, stepSignIn, "")
}

func TestAttestationEvidence(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("required", "")), accountsYAML)
	refused := func(name string, st int, out reply, status int, code string) {
		t.Helper()
		if st != status || out.Error != code {
			t.Errorf("%s: %d %v, want %d %s", name, st, out, status, code)
		}
	}
	a, p := e.app(), e.attest.apple.App(appleAppID)
	c := e.attestChallenge()
	req := attestationRequest{Platform: "apple", Challenge: c, KeyID: base64.StdEncoding.EncodeToString(p.KeyID()), Attestation: p.Attest(appleHash(c, a.key, t))}
	a.attested(a.submit(req))
	st, out := a.submit(req)
	refused("replayed", st, out, 400, "use_attestation_challenge")
	for _, spelling := range []string{c + "\n", "\r" + c, c + "="} {
		req.Challenge = spelling
		st, out = a.submit(req)
		refused("replayed, spelled differently", st, out, 400, "use_attestation_challenge")
	}

	// Evidence made for one DPoP key is no use with another.
	c = e.attestChallenge()
	thief := e.app()
	req.Challenge, req.Attestation = c, p.Attest(appleHash(c, a.key, t))
	st, out = thief.submit(req)
	refused("another app's evidence", st, out, 400, errInvalidAttestation)
	d := e.attest.android.Device(androidPkg, androidCert, false)
	c = e.attestChallenge()
	st, out = thief.submit(attestationRequest{Platform: "android", Challenge: c, Certificates: d.Attest(&a.key.priv.PublicKey, []byte(c))})
	refused("another device's key", st, out, 400, errInvalidAttestation)

	// A copy of the app, and a changed one.
	st, out = thief.attestApple(e.attest.apple.App("ZZZZZ12345.com.example.app"))
	refused("copy", st, out, 400, errInvalidAttestation)
	st, out = thief.attestAndroid(e.attest.android.Device(androidPkg, strings.Repeat("cd", 32), false))
	refused("repackaged", st, out, 400, errInvalidAttestation)
	if ev, _ := e.store.AuditEvents(e.ctx(), "app_attestation_failed", 1); len(ev) != 1 || ev[0].Detail["platform"] != "android" || !strings.Contains(ev[0].Detail["reason"].(string), "certificate") {
		t.Errorf("audit %+v", ev)
	}

	for name, ch := range map[string]string{
		"no challenge": "", "made up": "AAAA", "too long": strings.Repeat("A", 200),
		"old": e.gh.newAttestationChallenge(time.Now().Add(-time.Hour)),
	} {
		st, out = a.submit(attestationRequest{Platform: "android", Challenge: ch})
		refused(name, st, out, 400, "use_attestation_challenge")
	}
	st, out = a.submit(attestationRequest{Platform: "windows", Challenge: e.attestChallenge()})
	refused("platform", st, out, 400, "invalid_request")
	for _, id := range []string{"app2", "web"} { // no attestation configured
		x := e.app()
		x.id = id
		st, out = x.attestApple(p)
		refused(id, st, out, 400, "unauthorized_client")
	}
	res, err := http.Post(e.issuer+attestationPath, "application/json", strings.NewReader(`{"client_id":"app","platform":"apple"}`))
	if err != nil {
		t.Fatal(err)
	}
	refused("no proof", res.StatusCode, readReply(t, res), 400, "invalid_dpop_proof")
}

// After the first time, an app proves itself again without the platform's servers.
func TestAttestationRenewal(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("required", "")), accountsYAML)
	a, p := e.app(), e.attest.apple.App(appleAppID)
	again := func(a *nativeApp, platform string, assertion func(hash []byte) []byte) (int, reply) {
		c := e.attestChallenge()
		req := attestationRequest{Platform: platform, Challenge: c}
		if assertion != nil {
			req.Assertion = assertion(appleHash(c, a.key, t))
		}
		return a.submit(req)
	}
	if st, out := again(a, "apple", p.Assert); st != 400 || out.Error != errFreshAttestation {
		t.Errorf("before the first: %d %v", st, out)
	}
	a.attested(a.attestApple(func() *attesttest.AppleApp { p = e.attest.apple.App(appleAppID); return p }()))
	a.attested(again(a, "apple", p.Assert))
	a.attested(again(a, "apple", p.Assert))
	p.Counter = 0 // a copy of the key's state, or a replay
	if st, out := again(a, "apple", p.Assert); st != 400 || out.Error != errInvalidAttestation {
		t.Errorf("counter: %d %v", st, out)
	}
	if st, _ := again(a, "apple", e.attest.apple.App(appleAppID).Assert); st != 400 {
		t.Errorf("another key's assertion: %d", st)
	}
	if st, _ := again(a, "apple", nil); st != 400 {
		t.Errorf("no assertion: %d", st)
	}
	if st, _ := again(a, "android", nil); st != 400 {
		t.Errorf("an iPhone as an Android device: %d", st)
	}

	d, dev := e.app(), e.attest.android.Device(androidPkg, androidCert, false)
	d.attested(d.attestAndroid(dev))
	d.attested(again(d, "android", nil))
	stranger := e.app()
	if st, out := again(stranger, "android", nil); st != 400 || out.Error != errFreshAttestation {
		t.Errorf("a key nothing is known of: %d %v", st, out)
	}
	// Once Google revokes the device's key, neither works.
	e.attest.mu.Lock()
	e.attest.revoked = dev.BatchSerial()
	e.attest.mu.Unlock()
	e.gh.androidStatus.Forget()
	if st, _ := again(d, "android", nil); st != 400 {
		t.Errorf("revoked, renewing: %d", st)
	}
	if st, _ := stranger.attestAndroid(dev); st != 400 {
		t.Errorf("revoked, new: %d", st)
	}
	// Without Google's list nothing is decided on Android; Apple needs none.
	e.attest.mu.Lock()
	e.attest.down = true
	e.attest.mu.Unlock()
	e.gh.androidStatus.Forget()
	if st, out := stranger.attestAndroid(e.attest.android.Device(androidPkg, androidCert, false)); st != 503 {
		t.Errorf("no status list: %d %v", st, out)
	}
	stranger.attested(stranger.attestApple(e.attest.apple.App(appleAppID)))
}

// What the client's settings no longer allow stops being renewed.
func TestAttestationRenewalAfterChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("required", "      apple_development: true\n")), accountsYAML)
	cl, err := e.gh.resolveClient(e.ctx(), "app")
	if err != nil {
		t.Fatal(err)
	}
	attest := func(a *config.Attestation, body *attestationRequest, jkt, challenge string) error {
		body.Challenge = challenge
		_, err := e.gh.attestApp(e.ctx(), a, "app", body, jkt)
		return err
	}
	android, phone := newDPoPKey(t), newDPoPKey(t)
	d, p := e.attest.android.Device(androidPkg, androidCert, false), e.attest.apple.App(appleAppID)
	p.Environment, p.Category = "appattestdevelop", 0
	if err := attest(cl.Attestation, &attestationRequest{Platform: "android", Certificates: d.Attest(&android.priv.PublicKey, []byte("c"))}, android.jkt(t), "c"); err != nil {
		t.Fatal(err)
	}
	if err := attest(cl.Attestation, &attestationRequest{Platform: "apple", KeyID: base64.StdEncoding.EncodeToString(p.KeyID()), Attestation: p.Attest(appleHash("c", phone, t))}, phone.jkt(t), "c"); err != nil {
		t.Fatal(err)
	}
	renew := func(a *config.Attestation) (error, error) {
		return attest(a, &attestationRequest{Platform: "android"}, android.jkt(t), "d"),
			attest(a, &attestationRequest{Platform: "apple", Assertion: p.Assert(appleHash("d", phone, t))}, phone.jkt(t), "d")
	}
	if err1, err2 := renew(cl.Attestation); err1 != nil || err2 != nil {
		t.Errorf("unchanged: %v, %v", err1, err2)
	}
	changed := *cl.Attestation
	changed.AndroidCertificates, changed.AppleDevelopment = []string{strings.Repeat("cd", 32)}, false
	err1, err2 := renew(&changed)
	var r1, r2 *appattest.Error
	if !errors.As(err1, &r1) || !strings.Contains(r1.Reason, "certificate") || !errors.As(err2, &r2) || !strings.Contains(r2.Reason, "development") {
		t.Errorf("changed: %v, %v", err1, err2)
	}
}

// A sign-in is attested only if each of its requests was, and token requests are reported too.
func TestAttestationReportFollowUps(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("report", "")), accountsYAML)
	e.browser().signup("eve@example.com")
	uid := e.userID("eve@example.com")
	pw := []string{"auth_method", "password", "username", "eve@example.com", "password", strongPW}
	a := e.app()
	a.attested(a.attestApple(e.attest.apple.App(appleAppID)))
	st, out := a.start()
	a.wants(st, out, stepSignIn, "")
	jws := a.hdr.Get(attestationHeader)
	a.hdr.Del(attestationHeader)
	st, out = a.next(pw...)
	tok := a.tokens(st, out)
	if ev := e.lastAudit("login", uid); ev == nil || ev.Detail["attestation"] != "missing" {
		t.Errorf("first request only: %+v", ev)
	}
	a.refresh(tok.RefreshToken)
	if ev := e.lastAudit("token_refreshed", uid); ev == nil || ev.Detail["attestation"] != nil {
		t.Errorf("a grant without one: %+v", ev)
	}

	a.hdr.Set(attestationHeader, jws)
	b := e.app()
	b.key, b.hdr = a.key, a.hdr
	st, out = b.start(pw...)
	tok = b.tokens(st, out) // (without the header)
	if ev := e.lastAudit("grant_created", uid); ev == nil || ev.Detail["attestation"] == nil {
		t.Errorf("code: %+v", ev)
	}
	if st, r := b.refresh(tok.RefreshToken); st != 200 {
		t.Fatalf("refresh %d %+v", st, r)
	}
	if ev := e.lastAudit("token_refreshed", uid); ev == nil || ev.Detail["attestation"] != "missing" {
		t.Errorf("refresh: %+v", ev)
	}
}

// A sign-in begun unattested, before required was set, doesn't go on.
func TestAttestationRequiredMidway(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("required", "")), accountsYAML)
	a := e.app()
	a.attested(a.attestApple(e.attest.apple.App(appleAppID)))
	st, out := a.start()
	a.wants(st, out, stepSignIn, "")
	ix, err := e.store.PendingInteraction(e.ctx(), out.AuthSession)
	if err != nil {
		t.Fatal(err)
	}
	ix.Params.Attestation = attestationMissing
	if err := e.store.SetInteractionParams(e.ctx(), ix.IDHash, ix.Params); err != nil {
		t.Fatal(err)
	}
	st, out = a.next("auth_method", "password", "username", "eve@example.com", "password", strongPW)
	a.fails(st, out, 400, "invalid_session")
}

// report refuses nothing, and says what it found.
func TestAttestationReport(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("report", "")), accountsYAML)
	e.browser().signup("eve@example.com")
	for _, want := range []string{"missing", "invalid", "verified"} {
		a := e.app()
		switch want {
		case "invalid":
			a.hdr.Set(attestationHeader, "x")
		case "verified":
			a.attested(a.attestApple(e.attest.apple.App(appleAppID)))
		}
		st, out := a.start("auth_method", "password", "username", "eve@example.com", "password", strongPW)
		tok := a.tokens(st, out)
		if ev := e.lastAudit("login", e.userID("eve@example.com")); ev == nil || ev.Detail["attestation"] != want {
			t.Errorf("%s: audit %+v", want, ev)
		}
		if st, r := a.refresh(tok.RefreshToken); st != 200 { // (without the header)
			t.Errorf("%s: refresh %d %+v", want, st, r)
		}
	}
}

// An operator's own service can vouch for the app instead.
func TestAttestationOwnAttester(t *testing.T) {
	t.Parallel()
	attester := newDPoPKey(t)
	jwks, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &attester.priv.PublicKey, KeyID: "a1", Algorithm: "ES256", Use: "sig"}}})
	const uri = "https://apps.example.com/jwks.json"
	e := newEnv(t, inAppClients("    attestation: {jwks_uri: \""+uri+"\"}\n"), accountsYAML)
	e.jwks.mu.Lock()
	e.jwks.docs[uri] = string(jwks)
	e.jwks.mu.Unlock()
	a := e.app()
	sign := func(by *dpopKey, typ string, age time.Duration) string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: by.priv, KeyID: "a1"}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
		if err != nil {
			t.Fatal(err)
		}
		c := clientAttestationClaims{Subject: "app", IssuedAt: time.Now().Add(-age).Unix(), Expiry: time.Now().Add(1000 * time.Hour).Unix()}
		c.Cnf.JWK = jose.JSONWebKey{Key: &a.key.priv.PublicKey}
		tok, err := jwt.Signed(s).Claims(c).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	a.hdr.Set(attestationHeader, sign(attester, keys.TypClientAttestation, 0))
	st, out := a.start()
	a.wants(st, out, stepSignIn, "")
	for name, c := range map[string]struct{ jwt, code string }{
		"another signer": {sign(newDPoPKey(t), keys.TypClientAttestation, 0), errInvalidAttestation},
		"another type":   {sign(attester, "JWT", 0), errInvalidAttestation},
		"too old":        {sign(attester, keys.TypClientAttestation, 25*time.Hour), errFreshAttestation},
	} {
		a.hdr.Set(attestationHeader, c.jwt)
		if st, out := a.start(); st != 400 || out.challengeError.Error != c.code {
			t.Errorf("%s: %d %v", name, st, out.raw)
		}
	}
	// Gatehouse itself vouches for nothing here.
	if st, out := a.attestApple(e.attest.apple.App(appleAppID)); st != 400 || out.Error != "unauthorized_client" {
		t.Errorf("Gatehouse as the attester: %d %v", st, out)
	}
}

// One assertion can't be used by two requests at once.
func TestAttestationCounterRace(t *testing.T) {
	t.Parallel()
	e := newEnv(t, inAppClients(attestationYAML("required", "")), accountsYAML)
	a, p := e.app(), e.attest.apple.App(appleAppID)
	a.attested(a.attestApple(p))
	inst, err := e.store.AppInstance(e.ctx(), "app", a.key.jkt(t))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := e.store.AppInstanceSeen(e.ctx(), inst, 5); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, _ := e.store.AppInstanceSeen(e.ctx(), inst, 5); ok {
		t.Error("the same counter twice")
	}
	if _, err := e.store.Realm("other").AppInstance(e.ctx(), "app", a.key.jkt(t)); err != store.ErrNotFound {
		t.Errorf("another realm: %v", err)
	}
}
