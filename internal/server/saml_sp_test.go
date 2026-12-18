package server

import (
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

// ---- Gatehouse as a service provider, at a SAML identity provider made with the library ----

const (
	idpEntity = "https://idp.example.test/metadata"
	idpSSO    = "https://idp.example.test/sso"
)

type samlSPEnv struct {
	*env
	idp     *saml.IdentityProvider
	sps     map[string]*saml.EntityDescriptor // Gatehouse's service providers, by entity ID
	encrypt bool                              // assertions encrypted to Gatehouse
}

// GetServiceProvider gives the identity provider Gatehouse's metadata: without its
// encryption key unless encrypt is set (so tests can edit assertions).
func (x *samlSPEnv) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	ed, ok := x.sps[id]
	if !ok {
		return nil, os.ErrNotExist
	}
	if x.encrypt {
		return ed, nil
	}
	cp := *ed
	cp.SPSSODescriptors = slices.Clone(ed.SPSSODescriptors)
	for i := range cp.SPSSODescriptors {
		cp.SPSSODescriptors[i].KeyDescriptors = slices.DeleteFunc(slices.Clone(cp.SPSSODescriptors[i].KeyDescriptors),
			func(k saml.KeyDescriptor) bool { return k.Use == "encryption" })
	}
	return &cp, nil
}

func newSAMLSPEnv(t *testing.T, extra ...string) *samlSPEnv {
	t.Helper()
	dir := t.TempDir()
	key := samlKeys()
	x := &samlSPEnv{sps: map[string]*saml.EntityDescriptor{}}
	x.idp = &saml.IdentityProvider{Key: key, Signer: key, Certificate: selfSigned(t, key, "test idp"),
		MetadataURL: *mustURL(idpEntity), SSOURL: *mustURL(idpSSO), ServiceProviderProvider: x,
		NameIDFormats: []saml.NameIDFormat{saml.PersistentNameIDFormat}}
	md, _ := xml.MarshalIndent(x.idp.Metadata(), "", "  ")
	os.WriteFile(filepath.Join(dir, "idp.xml"), md, 0o644)
	spKey, spCert := writeKeyPair(t, dir, "sp", testKey, selfSigned(t, testKey, "gatehouse sp"))
	up := func(id, extra string) string {
		return "  - id: " + id + "\n    name: Corp " + id + "\n    type: saml\n    saml:\n      metadata_file: " + filepath.Join(dir, "idp.xml") +
			"\n      email: mail\n      trust_email: true\n      name: cn\n      groups: eduPersonAffiliation\n      key_file: " + spKey + "\n      certificate_file: " + spCert + "\n" + extra
	}
	x.env = newEnv(t, append([]string{"upstreams+:\n" + up("corp", "") + up("corp2", "      require_signed: response\n")}, extra...)...)
	for _, id := range []string{"corp", "corp2"} {
		res, err := http.Get(x.issuer + "/saml/sp/" + id)
		if err != nil {
			t.Fatal(err)
		}
		raw := readAll(t, res)
		ed, err := samlsp.ParseMetadata(raw)
		if err != nil {
			t.Fatalf("SP metadata: %v\n%s", err, raw)
		}
		if ed.EntityID != x.issuer+"/saml/sp/"+id {
			t.Fatalf("SP entity ID %q", ed.EntityID)
		}
		x.sps[ed.EntityID] = ed
	}
	return x
}

func readAll(t *testing.T, res *http.Response) []byte {
	t.Helper()
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// start begins an authorization request for the web app and signs in at upstream: it
// returns the AuthnRequest the identity provider received, validated.
func (x *samlSPEnv) start(t *testing.T, b *browser, upstream string) *saml.IdpAuthnRequest {
	t.Helper()
	at := b.follow(x.authorizeURL(&authReq{clientID: "web", redirect: webRedirect, scope: "openid email profile"}))
	if at.Path != "/ui/login" {
		t.Fatalf("expected the login page, got %s", at)
	}
	res := b.get(x.issuer + "/login/" + upstream + "?" + url.Values{"interaction": {at.Query().Get("i")}}.Encode())
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, idpSSO+"?") {
		t.Fatalf("login at %s: %d %s", upstream, res.StatusCode, loc)
	}
	q := mustURL(loc).Query()
	if q.Get("Signature") == "" || q.Get("RelayState") == "" {
		t.Errorf("AuthnRequest not signed, or without RelayState: %s", loc)
	}
	req, err := saml.NewIdpAuthnRequest(x.idp, httptest.NewRequest("GET", loc, nil))
	if err == nil {
		err = req.Validate()
	}
	if err != nil {
		t.Fatalf("AuthnRequest refused: %v", err)
	}
	if req.ACSEndpoint.Location != x.issuer+"/saml/acs/"+upstream {
		t.Fatalf("ACS %s", req.ACSEndpoint.Location)
	}
	return req
}

func corpUser(nameID string) *saml.Session {
	return &saml.Session{ID: "s1", NameID: nameID, NameIDFormat: string(saml.PersistentNameIDFormat), UserEmail: "carol@corp.test",
		UserCommonName: "Carol", Groups: []string{"staff"}, Index: "idx-1"}
}

// respond makes the identity provider's signed Response (edit changes the assertion first).
func (x *samlSPEnv) respond(t *testing.T, req *saml.IdpAuthnRequest, sess *saml.Session, edit func(*saml.IdpAuthnRequest)) []byte {
	t.Helper()
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, sess); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(req)
	}
	if err := req.MakeResponse(); err != nil {
		t.Fatal(err)
	}
	raw, err := xmlBytes(req.ResponseEl)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// post sends a Response to the ACS as the identity provider's page would, and follows
// the browser to where it ends up.
func (x *samlSPEnv) post(t *testing.T, b *browser, upstream string, raw []byte, relay string) *url.URL {
	t.Helper()
	res, err := b.c.PostForm(x.issuer+"/saml/acs/"+upstream, url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {relay}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	next, _ := res.Request.URL.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("ACS: %d", res.StatusCode)
	}
	if strings.HasPrefix(next.String(), x.issuer+"/ui/") {
		return next
	}
	return b.follow(next.String())
}

func signedIn(t *testing.T, u *url.URL) bool {
	t.Helper()
	return strings.HasPrefix(u.String(), webRedirect+"?") && u.Query().Get("code") != ""
}

func TestSAMLUpstreamSignIn(t *testing.T) {
	t.Parallel()
	x := newSAMLSPEnv(t)
	x.encrypt = true
	b := x.browser()
	req := x.start(t, b, "corp")
	raw := x.respond(t, req, corpUser("carol-1"), nil)
	if !strings.Contains(string(raw), "EncryptedAssertion") {
		t.Fatalf("not encrypted: %s", raw)
	}
	if u := x.post(t, b, "corp", raw, req.RelayState); !signedIn(t, u) {
		t.Fatalf("not signed in: %s", u)
	}
	var u struct {
		Email         string
		EmailVerified bool
		Name          string
		UpstreamSub   string
	}
	if err := x.store.DB().Table("users").Where("upstream = ?", "corp").Take(&u).Error; err != nil {
		t.Fatal(err)
	}
	if u.UpstreamSub != "carol-1" || u.Email != "carol@corp.test" || !u.EmailVerified || u.Name != "Carol" {
		t.Errorf("user %+v", u)
	}
}

func TestSAMLUpstreamRefusals(t *testing.T) {
	t.Parallel()
	x := newSAMLSPEnv(t)
	other := func(r *saml.IdpAuthnRequest) {}
	cases := map[string]struct {
		upstream string
		sess     *saml.Session
		edit     func(*saml.IdpAuthnRequest)
		mangle   func(t *testing.T, raw []byte, r *saml.IdpAuthnRequest) []byte
	}{
		"wrong audience": {edit: func(r *saml.IdpAuthnRequest) {
			r.Assertion.Conditions.AudienceRestrictions[0].Audience.Value = "https://other.example.test"
		}},
		"wrong destination": {edit: func(r *saml.IdpAuthnRequest) { r.ACSEndpoint.Location = x.issuer + "/saml/acs/corp2" }},
		"wrong recipient": {edit: func(r *saml.IdpAuthnRequest) {
			r.Assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "https://other.example.test/acs"
		}},
		"expired":                   {edit: func(r *saml.IdpAuthnRequest) { r.Now = time.Now().Add(-time.Hour) }, mangle: nil},
		"InResponseTo mismatch":     {edit: func(r *saml.IdpAuthnRequest) { r.Request.ID = "id-another-request" }},
		"transient NameID":          {sess: &saml.Session{ID: "s", NameID: "t-1", NameIDFormat: string(saml.TransientNameIDFormat)}, edit: other},
		"unsigned":                  {mangle: func(t *testing.T, _ []byte, r *saml.IdpAuthnRequest) []byte { return unsignedResponse(t, r) }},
		"response not signed":       {upstream: "corp2", mangle: func(t *testing.T, raw []byte, _ *saml.IdpAuthnRequest) []byte { return stripResponseSignature(t, raw) }},
		"XXE":                       {mangle: func(t *testing.T, raw []byte, _ *saml.IdpAuthnRequest) []byte { return withDoctype(raw) }},
		"XSW: evil assertion first": {mangle: func(t *testing.T, raw []byte, _ *saml.IdpAuthnRequest) []byte { return xswEvilFirst(t, raw) }},
		"XSW: signed assertion wrapped": {mangle: func(t *testing.T, raw []byte, _ *saml.IdpAuthnRequest) []byte {
			return xswWrapped(t, raw)
		}},
		"XSW: signed response wrapped": {mangle: func(t *testing.T, raw []byte, _ *saml.IdpAuthnRequest) []byte {
			return xswResponseWrapped(t, raw)
		}},
		"edited NameID": {mangle: func(t *testing.T, raw []byte, _ *saml.IdpAuthnRequest) []byte {
			return []byte(strings.Replace(string(raw), ">carol-1<", ">mallory-1<", 1))
		}},
	}
	for name, c := range cases {
		b := x.browser()
		up := c.upstream
		if up == "" {
			up = "corp"
		}
		req := x.start(t, b, up)
		sess := c.sess
		if sess == nil {
			sess = corpUser("carol-1")
		}
		raw := x.respond(t, req, sess, c.edit)
		if c.mangle != nil {
			raw = c.mangle(t, raw, req)
		}
		if u := x.post(t, b, up, raw, req.RelayState); signedIn(t, u) || errorCode(t, u) != "login_failed" {
			t.Errorf("%s: %s", name, u)
		}
	}
	if n := x.events("saml_response_rejected"); n != len(cases) {
		t.Errorf("%d saml_response_rejected, want %d", n, len(cases))
	}
	var users int64
	x.store.DB().Table("users").Where("upstream LIKE ?", "corp%").Count(&users)
	if users != 0 {
		t.Errorf("%d users created", users)
	}

	// Replayed: the same response twice (before the browser comes back).
	b := x.browser()
	req := x.start(t, b, "corp")
	raw := x.respond(t, req, corpUser("carol-1"), nil)
	res, _ := b.c.PostForm(x.issuer+"/saml/acs/corp", url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {req.RelayState}})
	res.Body.Close()
	first := res.Header.Get("Location")
	if u := x.post(t, b, "corp", raw, req.RelayState); errorCode(t, u) != "login_failed" {
		t.Errorf("replayed: %s", u)
	}
	if u := b.follow(first); !signedIn(t, u) {
		t.Errorf("first use: %s", u)
	}
	// An unsolicited response (no RelayState of ours).
	req = x.start(t, x.browser(), "corp")
	raw = x.respond(t, req, corpUser("carol-1"), nil)
	if u := x.post(t, x.browser(), "corp", raw, ""); errorCode(t, u) != "expired" {
		t.Errorf("unsolicited: %s", u)
	}
	// The browser that started the sign-in must finish it.
	b = x.browser()
	req = x.start(t, b, "corp")
	raw = x.respond(t, req, corpUser("carol-2"), nil)
	if u := x.post(t, x.browser(), "corp", raw, req.RelayState); errorCode(t, u) != "wrong_browser" {
		t.Errorf("another browser: %s", u)
	}
}

// Either signature will do by default: a response whose assertion alone is signed.
func TestSAMLUpstreamAssertionSigned(t *testing.T) {
	t.Parallel()
	x := newSAMLSPEnv(t)
	b := x.browser()
	req := x.start(t, b, "corp")
	raw := stripResponseSignature(t, x.respond(t, req, corpUser("carol-1"), nil))
	if u := x.post(t, b, "corp", raw, req.RelayState); !signedIn(t, u) {
		t.Fatalf("not signed in: %s", u)
	}
}

// A comment in the NameID (which canonicalization drops, so the signature holds) doesn't
// cut the identifier short.
func TestSAMLUpstreamNameIDComment(t *testing.T) {
	t.Parallel()
	x := newSAMLSPEnv(t)
	b := x.browser()
	req := x.start(t, b, "corp")
	raw := x.respond(t, req, corpUser("victim@corp.test.evil.example"), nil)
	raw = []byte(strings.Replace(string(raw), ">victim@corp.test.evil.example<", ">victim@corp.test<!---->.evil.example<", 1))
	if !strings.Contains(string(raw), "<!---->") {
		t.Fatal("no comment inserted")
	}
	if u := x.post(t, b, "corp", raw, req.RelayState); !signedIn(t, u) {
		t.Fatalf("not signed in: %s", u)
	}
	var subs []string
	x.store.DB().Table("users").Where("upstream = ?", "corp").Pluck("upstream_sub", &subs)
	if len(subs) != 1 || subs[0] != "victim@corp.test.evil.example" {
		t.Errorf("subjects %v", subs)
	}
}

// ---- response surgery ------------------------------------------------------------------

func parseDoc(t *testing.T, raw []byte) *etree.Document {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	return doc
}

func docBytes(t *testing.T, doc *etree.Document) []byte {
	t.Helper()
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func unsignedResponse(t *testing.T, r *saml.IdpAuthnRequest) []byte {
	t.Helper()
	a := *r.Assertion // signed by MakeResponse: unsigned here
	a.Signature = nil
	resp := saml.Response{ID: "_unsigned", InResponseTo: r.Request.ID, Version: "2.0", IssueInstant: time.Now(), Destination: r.ACSEndpoint.Location,
		Issuer: &saml.Issuer{Value: idpEntity}, Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}, Assertion: &a}
	raw, err := xmlBytes(resp.Element())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func stripResponseSignature(t *testing.T, raw []byte) []byte {
	t.Helper()
	doc := parseDoc(t, raw)
	sig := doc.Root().SelectElement("Signature")
	if sig == nil {
		t.Fatal("response not signed")
	}
	doc.Root().RemoveChild(sig)
	return docBytes(t, doc)
}

func withDoctype(raw []byte) []byte {
	return []byte(`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "carol-1">]>` + string(raw))
}

// xswEvilFirst puts an unsigned assertion for someone else before the signed one.
func xswEvilFirst(t *testing.T, raw []byte) []byte {
	t.Helper()
	doc := parseDoc(t, stripResponseSignature(t, raw))
	signed := doc.Root().SelectElement("Assertion")
	evil := signed.Copy()
	evil.RemoveChild(evil.SelectElement("Signature"))
	evil.CreateAttr("ID", "_evil")
	evil.FindElement(".//NameID").SetText("mallory-1")
	doc.Root().InsertChildAt(signed.Index(), evil)
	return docBytes(t, doc)
}

// xswWrapped hides the signed assertion inside an evil one (in its Advice).
func xswWrapped(t *testing.T, raw []byte) []byte {
	t.Helper()
	doc := parseDoc(t, stripResponseSignature(t, raw))
	signed := doc.Root().SelectElement("Assertion")
	evil := signed.Copy()
	evil.RemoveChild(evil.SelectElement("Signature"))
	evil.FindElement(".//NameID").SetText("mallory-1")
	advice := etree.NewElement("saml:Advice")
	advice.AddChild(signed.Copy())
	evil.AddChild(advice)
	doc.Root().RemoveChild(signed)
	doc.Root().AddChild(evil)
	return docBytes(t, doc)
}

// xswResponseWrapped makes an evil response, with an evil assertion, around the signed
// response (in its Extensions).
func xswResponseWrapped(t *testing.T, raw []byte) []byte {
	t.Helper()
	doc := parseDoc(t, raw)
	orig := doc.Root().Copy()
	evil := doc.Root()
	evil.CreateAttr("ID", "_evil-response")
	evil.RemoveChild(evil.SelectElement("Signature"))
	a := evil.SelectElement("Assertion")
	a.RemoveChild(a.SelectElement("Signature"))
	a.FindElement(".//NameID").SetText("mallory-1")
	ext := etree.NewElement("samlp:Extensions")
	ext.AddChild(orig)
	evil.InsertChildAt(evil.SelectElement("Status").Index(), ext)
	return docBytes(t, doc)
}

// An organization whose provider is a SAML upstream: home realm discovery sends its
// addresses there, and the sign-in completes.
func TestSAMLUpstreamHomeRealm(t *testing.T) {
	t.Parallel()
	x := newSAMLSPEnv(t, accountsYAML, orgsOn)
	x.mustAdmin(201, "POST", "/organizations", OrgSpec{Name: "Corp", Slug: "corp", Domains: []string{"corp.test"}, Upstream: "corp"})
	b := x.browser()
	id, csrf := b.loginPage(&authReq{clientID: "web", redirect: webRedirect, scope: "openid email profile"})
	st, out := b.call("POST", "/api/v1/interactions/"+id+"/password", csrf, map[string]any{"email": "carol@corp.test", "password": "whatever"})
	if st != 200 || !strings.Contains(out.Redirect, "/login/corp?interaction=") {
		t.Fatalf("password at corp.test: %d %v", st, out)
	}
	target, _ := url.Parse(x.issuer)
	target, _ = target.Parse(out.Redirect)
	res := b.get(target.String())
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, idpSSO+"?") {
		t.Fatalf("discovery to the SAML upstream: %d %s", res.StatusCode, loc)
	}
	req, err := saml.NewIdpAuthnRequest(x.idp, httptest.NewRequest("GET", loc, nil))
	if err == nil {
		err = req.Validate()
	}
	if err != nil {
		t.Fatal(err)
	}
	if u := x.post(t, b, "corp", x.respond(t, req, corpUser("carol-hrd"), nil), req.RelayState); !signedIn(t, u) {
		t.Fatalf("not signed in: %s", u)
	}
}
