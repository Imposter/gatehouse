package server

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/Imposter/gatehouse/internal/store"
)

// ---- keys and certificates -------------------------------------------------------------

var (
	samlKeysOnce sync.Once
	samlKeyB     *rsa.PrivateKey // a second key, for the other side of each exchange
)

func samlKeys() *rsa.PrivateKey {
	samlKeysOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		samlKeyB = k
	})
	return samlKeyB
}

func selfSigned(t *testing.T, key *rsa.PrivateKey, name string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

// writeKeyPair writes key and cert as PEM files in dir and returns their paths.
func writeKeyPair(t *testing.T, dir, name string, key *rsa.PrivateKey, cert *x509.Certificate) (string, string) {
	t.Helper()
	kp, cp := filepath.Join(dir, name+".key"), filepath.Join(dir, name+".crt")
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644)
	return kp, cp
}

// ---- the browser at SAML pages ---------------------------------------------------------

// samlPost is a page that posts a SAML message on: its form.
type samlPost struct {
	Action, Field, Message, RelayState string
	CSP                                string
}

var (
	formAction = regexp.MustCompile(`<form method="post" action="([^"]*)"`)
	formInput  = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
)

// toSAMLPost follows redirects from u until a page posts a SAML message, and returns its
// form; or, when the browser is sent somewhere else, nil and that URL.
func (b *browser) toSAMLPost(u string) (*samlPost, *url.URL) {
	b.e.t.Helper()
	for range 20 {
		res, err := b.c.Get(u)
		if err != nil {
			b.e.t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode == http.StatusOK && formAction.Match(body) {
			p := &samlPost{Action: html.UnescapeString(formAction.FindStringSubmatch(string(body))[1]), CSP: res.Header.Get("Content-Security-Policy")}
			for _, m := range formInput.FindAllStringSubmatch(string(body), -1) {
				switch name, v := m[1], html.UnescapeString(m[2]); name {
				case "RelayState":
					p.RelayState = v
				default:
					p.Field, p.Message = name, v
				}
			}
			return p, nil
		}
		if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
			b.e.t.Fatalf("GET %s: status %d: %s", u, res.StatusCode, body)
		}
		next, _ := res.Request.URL.Parse(res.Header.Get("Location"))
		if (!strings.HasPrefix(next.String(), b.e.issuer) && !strings.HasPrefix(next.String(), b.e.idp.srv.URL)) || strings.HasPrefix(next.String(), b.e.issuer+"/ui/") {
			return nil, next
		}
		u = next.String()
	}
	b.e.t.Fatal("too many redirects")
	return nil, nil
}

func (p *samlPost) decoded(t *testing.T) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(p.Message)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func errorCode(t *testing.T, u *url.URL) string {
	t.Helper()
	if u == nil || u.Path != "/ui/error" {
		t.Fatalf("want the error page, got %v", u)
	}
	return u.Query().Get("code")
}

// ---- Gatehouse as the identity provider -----------------------------------------------

const (
	spEntity = "https://sp.example.test/metadata"
	spACS    = "https://sp.example.test/acs"
	spSLO    = "https://sp.example.test/slo"
)

// samlIdPEnv is Gatehouse as a SAML identity provider with one service provider (sp), whose
// metadata is written from the library's service provider, as built here.
type samlIdPEnv struct {
	*env
	sp  *saml.ServiceProvider
	dir string
}

func newSAMLIdPEnv(t *testing.T, spYAML string, extra ...string) *samlIdPEnv {
	t.Helper()
	dir := t.TempDir()
	idpKey, idpCert := writeKeyPair(t, dir, "idp", testKey, selfSigned(t, testKey, "gatehouse idp"))
	spKey := samlKeys()
	sp := &saml.ServiceProvider{EntityID: spEntity, Key: spKey, Certificate: selfSigned(t, spKey, "sp"),
		SignatureMethod: dsig.RSASHA256SignatureMethod, AuthnNameIDFormat: saml.PersistentNameIDFormat}
	sp.AcsURL = *mustURL(spACS)
	sp.SloURL = *mustURL(spSLO)
	sp.LogoutBindings = []string{saml.HTTPRedirectBinding}
	sp.MetadataURL = *mustURL(spEntity)
	raw, _ := xml.MarshalIndent(sp.Metadata(), "", "  ")
	os.WriteFile(filepath.Join(dir, "sp.xml"), raw, 0o644)
	if spYAML == "" {
		spYAML = "    access: {any_user: true}\n"
	}
	yaml := "saml:\n  idp:\n    enabled: true\n    key_file: " + idpKey + "\n    certificate_file: " + idpCert + "\n" +
		"saml_service_providers:\n  - entity_id: " + spEntity + "\n    name: Example SP\n    metadata_file: " + filepath.Join(dir, "sp.xml") + "\n" +
		"    acs_urls: [" + spACS + "]\n" + spYAML
	e := newEnv(t, append([]string{yaml}, extra...)...)
	// The service provider reads Gatehouse's metadata.
	res, err := http.Get(e.issuer + "/saml/metadata")
	if err != nil {
		t.Fatal(err)
	}
	md, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/samlmetadata+xml" {
		t.Fatalf("metadata: %d %s", res.StatusCode, md)
	}
	ed, err := samlsp.ParseMetadata(md)
	if err != nil {
		t.Fatalf("metadata: %v\n%s", err, md)
	}
	if ed.EntityID != e.issuer+"/saml/metadata" {
		t.Fatalf("entity ID %q", ed.EntityID)
	}
	sp.IDPMetadata = ed
	return &samlIdPEnv{env: e, sp: sp, dir: dir}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// authnRequest is a request of the service provider, with the HTTP-Redirect binding.
func (x *samlIdPEnv) authnRequest(t *testing.T, edit func(*saml.AuthnRequest)) (string, string) {
	t.Helper()
	req, err := x.sp.MakeAuthenticationRequest(x.e().issuer+"/saml/sso", saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(req)
	}
	u, err := req.Redirect("relay-1", x.sp)
	if err != nil {
		t.Fatal(err)
	}
	return u.String(), req.ID
}

func (x *samlIdPEnv) e() *env { return x.env }

// assertion checks a response as the service provider does.
func (x *samlIdPEnv) assertion(t *testing.T, p *samlPost, requestIDs ...string) *saml.Assertion {
	t.Helper()
	if p == nil {
		t.Fatal("no SAML response")
	}
	if p.Action != spACS || p.Field != "SAMLResponse" {
		t.Fatalf("posted to %s (%s)", p.Action, p.Field)
	}
	a, err := x.sp.ParseXMLResponse(p.decoded(t), requestIDs, *mustURL(spACS))
	if err != nil {
		t.Fatalf("response refused: %v\n%s", samlPrivateErr(err), p.decoded(t))
	}
	return a
}

func attrValue(a *saml.Assertion, friendly string) []string {
	var out []string
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			if at.FriendlyName == friendly || at.Name == friendly {
				for _, v := range at.Values {
					out = append(out, v.Value)
				}
			}
		}
	}
	return out
}

func TestSAMLIdPSignIn(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, `    access: {any_user: true}
    attributes:
      - {name: "urn:oid:0.9.2342.19200300.100.1.3", friendly_name: mail, name_format: uri, user: email}
      - {name: displayName, user: name}
      - {name: roles, roles: realm}
      - {name: dept, value: engineering}
`)
	b := x.browser()
	u, id := x.authnRequest(t, nil)
	p, other := b.toSAMLPost(u)
	if other != nil {
		t.Fatalf("sent to %s", other)
	}
	if p.RelayState != "relay-1" {
		t.Errorf("RelayState %q", p.RelayState)
	}
	if !strings.Contains(p.CSP, "form-action https://sp.example.test") || strings.Contains(p.CSP, "unsafe-inline") {
		t.Errorf("CSP %q", p.CSP)
	}
	a := x.assertion(t, p, id)
	nid := a.Subject.NameID
	if nid.Format != string(saml.PersistentNameIDFormat) || nid.SPNameQualifier != spEntity || nid.Value == "" || strings.Contains(nid.Value, "alice") {
		t.Errorf("NameID %+v", nid)
	}
	if v := attrValue(a, "mail"); len(v) != 1 || v[0] != "alice@example.com" {
		t.Errorf("mail %v", v)
	}
	if v := attrValue(a, "displayName"); len(v) != 1 || v[0] != "Alice" {
		t.Errorf("displayName %v", v)
	}
	if v := attrValue(a, "roles"); len(v) != 1 || v[0] != "admin" {
		t.Errorf("roles %v", v)
	}
	if v := attrValue(a, "dept"); len(v) != 1 || v[0] != "engineering" {
		t.Errorf("dept %v", v)
	}
	if len(a.AuthnStatements) != 1 || a.AuthnStatements[0].SessionIndex == "" {
		t.Errorf("authn statement %+v", a.AuthnStatements)
	}
	// Both signed (the defaults), the signatures where the schema puts them.
	raw := string(p.decoded(t))
	if strings.Count(raw, "<ds:Signature ") != 2 || !regexp.MustCompile(`</saml:Issuer><ds:Signature`).MatchString(raw) {
		t.Errorf("signatures: %s", raw)
	}
	// The form's script is a file of its own.
	if res, err := http.Get(x.issuer + "/saml/post.js"); err != nil || res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/javascript") {
		t.Errorf("post.js: %v %v", res, err)
	}

	// Again in the same browser: signed in already, the same NameID.
	u2, id2 := x.authnRequest(t, nil)
	logins := x.idp.logins
	p2, _ := b.toSAMLPost(u2)
	a2 := x.assertion(t, p2, id2)
	if a2.Subject.NameID.Value != nid.Value || x.idp.logins != logins {
		t.Errorf("second sign-in: NameID %q (was %q), upstream logins %d (was %d)", a2.Subject.NameID.Value, nid.Value, x.idp.logins, logins)
	}
	// The same request again is refused.
	if _, at := b.toSAMLPost(u2); errorCode(t, at) != "invalid_request" {
		t.Errorf("replayed request: %v", at)
	}
	if n := x.events("saml_assertion_issued"); n != 2 {
		t.Errorf("%d saml_assertion_issued", n)
	}
	if n := x.events("saml_request_rejected"); n != 1 {
		t.Errorf("%d saml_request_rejected", n)
	}
}

// events counts an audit event.
func (e *env) events(event string) int {
	e.t.Helper()
	evs, err := e.store.AuditEvents(e.ctx(), event, 100)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(evs)
}

func TestSAMLIdPPostBindingAndEncryption(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, "    access: {any_user: true}\n    encrypt_assertion: true\n    sign_response: false\n    name_id_format: email\n")
	x.sp.EncryptionKey = samlKeys()
	x.sp.AuthnNameIDFormat = saml.EmailAddressNameIDFormat
	b := x.browser()
	req, err := x.sp.MakeAuthenticationRequest(x.issuer+"/saml/sso", saml.HTTPPostBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := xmlBytes(req.Element())
	res, err := b.c.PostForm(x.issuer+"/saml/sso", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {"r2"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, x.issuer+"/saml/sso/continue?s=") {
		t.Fatalf("POST binding: %d %s", res.StatusCode, loc)
	}
	p, other := b.toSAMLPost(loc)
	if other != nil {
		t.Fatalf("sent to %s", other)
	}
	body := string(p.decoded(t))
	if !strings.Contains(body, "EncryptedAssertion") || strings.Contains(body, "alice@example.com") || !strings.Contains(body, "aes256-gcm") {
		t.Fatalf("not encrypted with AES-GCM: %s", body)
	}
	a := x.assertion(t, p, req.ID)
	if a.Subject.NameID.Format != string(saml.EmailAddressNameIDFormat) || a.Subject.NameID.Value != "alice@example.com" {
		t.Errorf("NameID %+v", a.Subject.NameID)
	}
	if p.RelayState != "r2" {
		t.Errorf("RelayState %q", p.RelayState)
	}
}

func TestSAMLIdPRefusals(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, "    access: {emails: [bob@example.com]}\n    want_authn_requests_signed: true\n")
	b := x.browser()
	cases := map[string]struct {
		edit func(*saml.AuthnRequest)
		code string
	}{
		"unknown service provider": {func(r *saml.AuthnRequest) { r.Issuer.Value = "https://unknown.example.test" }, "invalid_client"},
		"wrong ACS URL":            {func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = "https://sp.example.test/other" }, "invalid_request"},
		"expired":                  {func(r *saml.AuthnRequest) { r.IssueInstant = time.Now().Add(-time.Hour) }, "invalid_request"},
		"wrong destination":        {func(r *saml.AuthnRequest) { r.Destination = "https://elsewhere.example.test/sso" }, "invalid_request"},
	}
	for name, c := range cases {
		u, _ := x.authnRequest(t, c.edit)
		// (The query's signature doesn't cover where it is sent.)
		u = strings.Replace(u, "https://elsewhere.example.test/sso", x.issuer+"/saml/sso", 1)
		if _, at := b.toSAMLPost(u); errorCode(t, at) != c.code {
			t.Errorf("%s: %v", name, at)
		}
	}
	// Unsigned, from a service provider whose requests must be signed.
	x.sp.SignatureMethod = ""
	u, _ := x.authnRequest(t, nil)
	if _, at := b.toSAMLPost(u); errorCode(t, at) != "invalid_request" {
		t.Errorf("unsigned: %v", at)
	}
	// A document type declaration (entity expansion).
	xxe := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]><samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" Version="2.0" IssueInstant="` +
		time.Now().UTC().Format(time.RFC3339) + `"><saml:Issuer>&e;</saml:Issuer></samlp:AuthnRequest>`
	if _, at := b.toSAMLPost(x.issuer + "/saml/sso?" + url.Values{"SAMLRequest": {deflated(t, xxe)}}.Encode()); errorCode(t, at) != "invalid_request" {
		t.Errorf("XXE: %v", at)
	}
	if n := x.events("saml_request_rejected"); n != 6 {
		t.Errorf("%d saml_request_rejected", n)
	}
	// A user the access rule doesn't allow: a status response, no assertion.
	x.sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	u, id := x.authnRequest(t, nil)
	p, other := b.toSAMLPost(u)
	if other != nil {
		t.Fatalf("access denied: sent to %s", other)
	}
	_, err := x.sp.ParseXMLResponse(p.decoded(t), []string{id}, *mustURL(spACS))
	var bad saml.ErrBadStatus
	if !errors.As(samlPrivateErr(err), &bad) || bad.Status != saml.StatusResponder || !strings.Contains(string(p.decoded(t)), saml.StatusRequestDenied) {
		t.Errorf("access denied: %v", samlPrivateErr(err))
	}
}

func deflated(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write([]byte(s))
	w.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestSAMLIdPPassiveForceAndImpersonation(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, "")
	b := x.browser()
	yes := true
	// IsPassive without a session: NoPassive.
	u, id := x.authnRequest(t, func(r *saml.AuthnRequest) { r.IsPassive = &yes })
	p, _ := b.toSAMLPost(u)
	if p == nil || !strings.Contains(string(p.decoded(t)), saml.StatusNoPassive) {
		t.Fatalf("passive: %+v", p)
	}
	if _, err := x.sp.ParseXMLResponse(p.decoded(t), []string{id}, *mustURL(spACS)); err == nil {
		t.Error("passive response accepted as a sign-in")
	}
	// Signed in; ForceAuthn signs in again at the provider.
	u, id = x.authnRequest(t, nil)
	p, _ = b.toSAMLPost(u)
	x.assertion(t, p, id)
	logins := x.idp.logins
	u, id = x.authnRequest(t, func(r *saml.AuthnRequest) { r.ForceAuthn = &yes })
	p, _ = b.toSAMLPost(u)
	x.assertion(t, p, id)
	if x.idp.logins != logins+1 || x.idp.prompt != "login" {
		t.Errorf("ForceAuthn: logins %d (was %d), prompt %q", x.idp.logins, logins, x.idp.prompt)
	}
	// Impersonated sessions get no assertions.
	if err := x.store.DB().Exec("UPDATE sessions SET impersonator_id = 'someone'").Error; err != nil {
		t.Fatal(err)
	}
	u, _ = x.authnRequest(t, nil)
	if _, at := b.toSAMLPost(u); errorCode(t, at) != "impersonating" {
		t.Errorf("impersonating: %v", at)
	}
}

func TestSAMLIdPInitiated(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, "")
	b := x.browser()
	if _, at := b.toSAMLPost(x.issuer + "/saml/sso/start?sp=" + url.QueryEscape(spEntity)); errorCode(t, at) != "invalid_client" {
		t.Errorf("not allowed: %v", at)
	}
	y := newSAMLIdPEnv(t, "    access: {any_user: true}\n    allow_idp_initiated: true\n    default_relay_state: /home\n")
	b = y.browser()
	p, other := b.toSAMLPost(y.issuer + "/saml/sso/start?sp=" + url.QueryEscape(spEntity))
	if other != nil {
		t.Fatalf("sent to %s", other)
	}
	if p.RelayState != "/home" {
		t.Errorf("RelayState %q", p.RelayState)
	}
	if _, err := y.sp.ParseXMLResponse(p.decoded(t), []string{"x"}, *mustURL(spACS)); err == nil {
		t.Error("an unsolicited response accepted by a service provider that takes none")
	}
	y.sp.AllowIDPInitiated = true
	a := y.assertion(t, p)
	if a.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo != "" {
		t.Error("InResponseTo set")
	}
}

func TestSAMLIdPSingleLogout(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, "")
	b := x.browser()
	u, id := x.authnRequest(t, nil)
	p, _ := b.toSAMLPost(u)
	a := x.assertion(t, p, id)
	if sess, _ := b.session(); sess == nil {
		t.Fatal("not signed in")
	}
	// The service provider's logout request, by NameID and SessionIndex.
	lr, err := x.sp.MakeLogoutRequest(x.issuer+"/saml/slo", a.Subject.NameID.Value, saml.WithSessionIndex(a.AuthnStatements[0].SessionIndex))
	if err != nil {
		t.Fatal(err)
	}
	lu, err := x.sp.RedirectLogoutRequestURL(lr, "bye")
	if err != nil {
		t.Fatal(err)
	}
	res := b.get(lu.String())
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), spSLO+"?") || loc.Query().Get("SAMLResponse") == "" || loc.Query().Get("RelayState") != "bye" {
		t.Fatalf("logout response: %d %s", res.StatusCode, loc)
	}
	if _, err := x.sp.ParseLogoutResponse(httptest.NewRequest("GET", loc.String(), nil), []string{lr.ID}); err != nil {
		t.Errorf("logout response refused: %v", samlPrivateErr(err))
	}
	if sess, _ := b.session(); sess != nil {
		t.Error("still signed in")
	}
	// Replayed: refused.
	if at := b.follow(lu.String()); errorCode(t, at) != "invalid_request" {
		t.Errorf("replayed logout: %v", at)
	}
	// Unsigned: refused.
	x.sp.SignatureMethod = ""
	lu, _ = x.sp.MakeRedirectLogoutRequest(a.Subject.NameID.Value, "", saml.WithSessionIndex(a.AuthnStatements[0].SessionIndex))
	if at := b.follow(lu.String()); errorCode(t, at) != "invalid_request" {
		t.Errorf("unsigned logout: %v", at)
	}
}

// session is the browser's Gatehouse session, if it has a live one.
func (b *browser) session() (*store.Session, error) {
	for _, c := range b.jar.Cookies(mustURL(b.e.issuer)) {
		if c.Name == cookieSession {
			return b.e.store.SessionByHash(context.Background(), store.Hash(c.Value))
		}
	}
	return nil, nil
}

// A session's end reaches a service provider with a SOAP logout endpoint.
func TestSAMLIdPLogoutFanOut(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, "")
	// The service provider publishes a SOAP logout endpoint (at the test's hook server).
	md := strings.Replace(mustRead(t, filepath.Join(x.dir, "sp.xml")), "<SingleLogoutService", `<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.example.test/soap"></SingleLogoutService><SingleLogoutService`, 1)
	os.WriteFile(filepath.Join(x.dir, "sp.xml"), []byte(md), 0o644)
	b := x.browser()
	u, id := x.authnRequest(t, nil)
	p, _ := b.toSAMLPost(u)
	a := x.assertion(t, p, id)
	sess, _ := b.session()
	x.store.RevokeSession(context.Background(), sess.IDHash, "")
	if n, err := x.gh.deliverRound(context.Background()); n != 1 || err != nil {
		t.Fatalf("delivered %d: %v", n, err)
	}
	x.hooks.mu.Lock()
	defer x.hooks.mu.Unlock()
	if len(x.hooks.calls) != 1 {
		t.Fatalf("%d calls", len(x.hooks.calls))
	}
	c := x.hooks.calls[0]
	body := string(c.Body)
	if c.URL != "https://sp.example.test/soap" || !strings.HasPrefix(c.ContentType, "text/xml") || !strings.Contains(body, "LogoutRequest") ||
		!strings.Contains(body, a.Subject.NameID.Value) || !strings.Contains(body, a.AuthnStatements[0].SessionIndex) || !strings.Contains(body, "Signature") {
		t.Errorf("SOAP logout: %+v %s", c, body)
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The admin console lists the service providers.
func TestSAMLAdminList(t *testing.T) {
	t.Parallel()
	x := newSAMLIdPEnv(t, "")
	type list struct {
		Enabled          bool                       `json:"enabled"`
		EntityID         string                     `json:"entity_id"`
		ServiceProviders []*SAMLServiceProviderInfo `json:"service_providers"`
	}
	got := as[list](x.mustAdmin(200, "GET", "/saml", nil))
	if !got.Enabled || got.EntityID != x.issuer+"/saml/metadata" || len(got.ServiceProviders) != 1 {
		t.Fatalf("%+v", got)
	}
	sp := got.ServiceProviders[0]
	if sp.EntityID != spEntity || sp.Name != "Example SP" || sp.Metadata != "file" || sp.NameIDFormat != "persistent" ||
		!sp.SignAssertion || !sp.SignResponse || sp.AllowIDPInitiated || !slices.Equal(sp.ACSURLs, []string{spACS}) ||
		!slices.Equal(sp.Attributes, []string{"mail", "displayName"}) {
		t.Fatalf("%+v", sp)
	}
	// Without the identity provider, the list is empty.
	e := newEnv(t)
	if got := as[list](e.mustAdmin(200, "GET", "/saml", nil)); got.Enabled || got.ServiceProviders == nil || len(got.ServiceProviders) != 0 {
		t.Fatalf("%+v", got)
	}
}
