package config

import (
	"strings"
	"testing"
)

func parseSAML(t *testing.T, yaml string) (*Config, error) {
	t.Helper()
	return Parse([]byte("issuer: https://auth.example.com\nlocal: {enabled: true}\n"+yaml), t.TempDir())
}

func TestSAMLServiceProviders(t *testing.T) {
	c, err := parseSAML(t, `
saml:
  idp: {enabled: true}
saml_service_providers:
  - entity_id: https://app.example.com/saml
    acs_urls: [https://app.example.com/saml/acs]
    access: {any_user: true}
  - entity_id: urn:example:wiki
    name: Wiki
    metadata_url: https://wiki.example.com/saml/metadata
    name_id_format: email
    sign_response: false
    access: {domains: [example.com]}
    attributes:
      - {name: email, user: email, name_format: basic}
      - {name: groups, groups: names}
`)
	if err != nil {
		t.Fatal(err)
	}
	idp := c.SAML.IdP
	if idp.EntityID != "https://auth.example.com/saml/metadata" || idp.KeyType != "rsa" || !strings.HasSuffix(idp.KeyFile, "saml-idp.key") || idp.AssertionTTL.D().Minutes() != 5 {
		t.Errorf("idp defaults: %+v", idp)
	}
	app := c.SAMLServiceProvider("https://app.example.com/saml")
	if app == nil || app.NameIDFormat != NameIDPersistent || !app.SignsAssertion() || !app.SignsResponse() || len(app.Attributes) != 2 || app.Name != app.EntityID {
		t.Errorf("app: %+v", app)
	}
	wiki := c.SAMLServiceProvider("urn:example:wiki")
	if wiki == nil || wiki.SignsResponse() || wiki.MetadataRefresh.D().Hours() != 24 || wiki.Attributes[0].NameFormat != "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" || wiki.Attributes[1].Mapper() == nil {
		t.Errorf("wiki: %+v", wiki)
	}
	if c.SAMLServiceProvider("urn:unknown") != nil {
		t.Error("unknown service provider found")
	}
}

func TestSAMLRejects(t *testing.T) {
	const idp = "saml:\n  idp: {enabled: true}\n"
	sp := func(s string) string { return idp + "saml_service_providers:\n  - " + s + "\n" }
	cases := map[string]string{
		"sp without idp":          "saml_service_providers:\n  - {entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}}\n",
		"no entity id":            sp("{acs_urls: [https://a.example/acs], access: {any_user: true}}"),
		"relative entity id":      sp("{entity_id: a-example, acs_urls: [https://a.example/acs], access: {any_user: true}}"),
		"no endpoints":            sp("{entity_id: https://a.example, access: {any_user: true}}"),
		"http acs":                sp("{entity_id: https://a.example, acs_urls: [http://a.example/acs], access: {any_user: true}}"),
		"acs with fragment":       sp("{entity_id: https://a.example, acs_urls: ['https://a.example/acs#x'], access: {any_user: true}}"),
		"http metadata":           sp("{entity_id: https://a.example, metadata_url: http://a.example/md, access: {any_user: true}}"),
		"no access":               sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs]}"),
		"nothing signed":          sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, sign_assertion: false, sign_response: false}"),
		"bad name id":             sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, name_id_format: transient}"),
		"encrypt without cert":    sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, encrypt_assertion: true}"),
		"signed without cert":     sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, want_authn_requests_signed: true}"),
		"relay without idp-init":  sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, default_relay_state: /x}"),
		"attribute two sources":   sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, attributes: [{name: a, user: email, value: x}]}"),
		"attribute bad user":      sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, attributes: [{name: a, user: password}]}"),
		"org without orgs":        sp("{entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}, attributes: [{name: a, org: slug}]}"),
		"duplicate":               idp + "saml_service_providers:\n  - {entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}}\n  - {entity_id: https://a.example, acs_urls: [https://a.example/acs], access: {any_user: true}}\n",
		"bad key type":            "saml:\n  idp: {enabled: true, key_type: dsa}\n",
		"short ttl":               "saml:\n  idp: {enabled: true, assertion_ttl: 1s}\n",
		"upstream oauth fields":   "upstreams:\n  - {id: s, type: saml, client_id: x, saml: {metadata_url: https://idp.example/md}}\n",
		"upstream no metadata":    "upstreams:\n  - {id: s, type: saml, saml: {}}\n",
		"upstream http":           "upstreams:\n  - {id: s, type: saml, saml: {metadata_url: http://idp.example/md}}\n",
		"upstream email sub":      "upstreams:\n  - {id: s, type: saml, saml: {metadata_url: https://idp.example/md, subject: mail}}\n",
		"upstream trust no email": "upstreams:\n  - {id: s, type: saml, saml: {metadata_url: https://idp.example/md, trust_email: true}}\n",
		"upstream require":        "upstreams:\n  - {id: s, type: saml, saml: {metadata_url: https://idp.example/md, require_signed: none}}\n",
		"saml on oidc":            "upstreams:\n  - {id: s, issuer: https://idp.example, client_id: x, saml: {metadata_url: https://idp.example/md}}\n",
	}
	for name, y := range cases {
		if _, err := parseSAML(t, y); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := parseSAML(t, "upstreams:\n  - {id: corp, type: saml, saml: {metadata_url: https://idp.example/md, email: mail}}\n")
	if err != nil {
		t.Fatal(err)
	}
	up := c.Upstream("corp")
	if !up.IsSAML() || up.SAML.RequireSigned != "either" || !up.SAML.SignsRequests() || c.SAMLEntityID(up) != "https://auth.example.com/saml/sp/corp" {
		t.Errorf("saml upstream: %+v", up.SAML)
	}
}
