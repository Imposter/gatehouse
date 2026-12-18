package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// SAML is SAML 2.0 with Gatehouse as the identity provider for SAML service providers
// (saml_service_providers). Gatehouse as a SAML service provider, signing people in at an
// external SAML identity provider, is an upstream of type saml (UpstreamSAML).
type SAML struct {
	IdP *SAMLIdP `yaml:"idp"`
}

// SAMLIdP is the realm's SAML identity provider.
type SAMLIdP struct {
	Enabled bool `yaml:"enabled"`
	// EntityID names the identity provider. Default <issuer>/saml/metadata (where its
	// metadata is published).
	EntityID string `yaml:"entity_id"`
	// KeyType is the signing key generated in signing.keys_dir when key_file is not set:
	// rsa (RSA-3072 with RSA-SHA256, the default: every service provider takes it) or ecdsa
	// (P-256 with ECDSA-SHA256).
	KeyType string `yaml:"key_type"`
	// KeyFile and CertificateFile are a signing key (PKCS#8 or PKCS#1 PEM) and its X.509
	// certificate (PEM) of your own. Default: saml-idp.key and saml-idp.crt in
	// signing.keys_dir, generated (with a self-signed certificate) on first start.
	KeyFile         string `yaml:"key_file"`
	CertificateFile string `yaml:"certificate_file"`
	// PreviousCertificates are retired signing certificates (PEM files) still published in
	// the metadata after a rotation, so service providers that refresh it trust the new key
	// before the old one goes.
	PreviousCertificates []string `yaml:"previous_certificates"`
	// AssertionTTL is how long an assertion may be presented. Default 5m, at most 10m.
	AssertionTTL Duration `yaml:"assertion_ttl"`
}

// SAMLServiceProvider is an application that signs people in with Gatehouse over SAML.
type SAMLServiceProvider struct {
	EntityID string `yaml:"entity_id" json:"entity_id"`
	Name     string `yaml:"name" json:"name,omitempty"`
	// ACSURLs are the assertion consumer service URLs responses may go to, compared
	// exactly. With metadata, only its endpoints that are also listed here are used; without
	// acs_urls, every HTTP-POST endpoint of the metadata.
	ACSURLs []string `yaml:"acs_urls" json:"acs_urls,omitempty"`
	// SLOURL is the service provider's single logout endpoint (HTTP-Redirect binding), when
	// it publishes no metadata.
	SLOURL string `yaml:"slo_url" json:"slo_url,omitempty"`
	// MetadataURL or MetadataFile is the service provider's SAML metadata: its endpoints and
	// certificates. A URL is fetched over https (through the address guard: no private
	// addresses) and refreshed every metadata_refresh; with metadata_signing_certificate_file
	// it must carry a valid signature made with that certificate.
	MetadataURL                    string   `yaml:"metadata_url" json:"metadata_url,omitempty"`
	MetadataFile                   string   `yaml:"metadata_file" json:"metadata_file,omitempty"`
	MetadataSigningCertificateFile string   `yaml:"metadata_signing_certificate_file" json:"-"`
	MetadataRefresh                Duration `yaml:"metadata_refresh" json:"metadata_refresh,omitempty"`
	// CertificateFile is the service provider's certificate (PEM), when it publishes no
	// metadata: it verifies signed requests and, with encrypt_assertion, encrypts to it.
	CertificateFile string `yaml:"certificate_file" json:"-"`
	// NameIDFormat is the subject's NameID: persistent (the default: an opaque identifier
	// for the user that is the same at every sign-in to this service provider and differs
	// at every other one) or email (the user's verified address, which can change: only for
	// service providers that need it).
	NameIDFormat string `yaml:"name_id_format" json:"name_id_format,omitempty"`
	// Attributes are the assertion's attributes. Default: mail and displayName.
	Attributes []*SAMLAttribute `yaml:"attributes" json:"attributes,omitempty"`
	// Access says who may sign in to the service provider.
	Access *Access `yaml:"access" json:"access,omitempty"`
	// RequireACR is the acr level every sign-in to the service provider must reach.
	RequireACR string `yaml:"require_acr" json:"require_acr,omitempty"`
	// SignAssertion and SignResponse sign the assertion and the response. Both default
	// true; at least one must be.
	SignAssertion *bool `yaml:"sign_assertion" json:"sign_assertion,omitempty"`
	SignResponse  *bool `yaml:"sign_response" json:"sign_response,omitempty"`
	// EncryptAssertion encrypts assertions to the service provider's encryption
	// certificate (AES-256-GCM, the key wrapped with RSA-OAEP).
	EncryptAssertion bool `yaml:"encrypt_assertion" json:"encrypt_assertion,omitempty"`
	// WantAuthnRequestsSigned refuses authentication requests without a valid signature.
	WantAuthnRequestsSigned bool `yaml:"want_authn_requests_signed" json:"want_authn_requests_signed,omitempty"`
	// AllowIDPInitiated lets a sign-in start at Gatehouse (<issuer>/saml/sso/start?sp=...)
	// with an unsolicited response. Off by default: see docs/saml.md for the risk.
	AllowIDPInitiated bool `yaml:"allow_idp_initiated" json:"allow_idp_initiated,omitempty"`
	// DefaultRelayState is the RelayState of an IdP-initiated sign-in that names none.
	DefaultRelayState string `yaml:"default_relay_state" json:"default_relay_state,omitempty"`
	Theme             string `yaml:"theme" json:"theme,omitempty"`

	metadataSigningCert string
	certificate         string
}

// SAMLAttribute is one attribute of the assertions for a service provider: Name (as the
// service provider expects it), and where its values come from. Exactly one of User,
// Roles, Org, Attribute, Groups, UpstreamClaim and Value is set; the last four are the
// sources of claim mappers.
type SAMLAttribute struct {
	Name         string `yaml:"name" json:"name"`
	FriendlyName string `yaml:"friendly_name" json:"friendly_name,omitempty"`
	// NameFormat: uri (urn:oasis:names:tc:SAML:2.0:attrname-format:uri), basic or
	// unspecified (the default).
	NameFormat string `yaml:"name_format" json:"name_format,omitempty"`
	// User is a field of the user: id, email (when verified), name or username (the
	// email's local part).
	User string `yaml:"user" json:"user,omitempty"`
	// Roles is "realm": the user's realm roles.
	Roles string `yaml:"roles" json:"roles,omitempty"`
	// Org is a field of the organization the sign-in is for: id, slug, name or roles.
	Org           string `yaml:"org" json:"org,omitempty"`
	Attribute     string `yaml:"attribute" json:"attribute,omitempty"`
	Groups        string `yaml:"groups" json:"groups,omitempty"`
	UpstreamClaim string `yaml:"upstream_claim" json:"upstream_claim,omitempty"`
	Upstream      string `yaml:"upstream" json:"upstream,omitempty"`
	Value         any    `yaml:"value" json:"value,omitempty"`

	mapper *ClaimMapper
}

// Mapper is the claim mapper an attribute with a claim mapper's source reads its value
// through (nil for user, roles and org attributes).
func (a *SAMLAttribute) Mapper() *ClaimMapper { return a.mapper }

// SAML NameID formats.
const (
	NameIDPersistent = "persistent"
	NameIDEmail      = "email"
)

// SignsAssertion and SignsResponse report what is signed.
func (sp *SAMLServiceProvider) SignsAssertion() bool {
	return sp.SignAssertion == nil || *sp.SignAssertion
}
func (sp *SAMLServiceProvider) SignsResponse() bool {
	return sp.SignResponse == nil || *sp.SignResponse
}

// DisplayName is the name shown on the sign-in page.
func (sp *SAMLServiceProvider) DisplayName() string {
	if sp.Name != "" {
		return sp.Name
	}
	return sp.EntityID
}

// MetadataSigningCertificate is the PEM certificate the metadata must be signed with, or "".
func (sp *SAMLServiceProvider) MetadataSigningCertificate() string { return sp.metadataSigningCert }

// Certificate is the PEM certificate of a service provider without metadata, or "".
func (sp *SAMLServiceProvider) Certificate() string { return sp.certificate }

// SAMLIdPEnabled reports whether the realm is a SAML identity provider.
func (c *Config) SAMLIdPEnabled() bool { return c.SAML.IdP != nil && c.SAML.IdP.Enabled }

// SAMLServiceProvider looks a service provider up by entity ID.
func (c *Config) SAMLServiceProvider(entityID string) *SAMLServiceProvider {
	if !c.SAMLIdPEnabled() {
		return nil
	}
	return c.samlSPs[entityID]
}

var samlAttrFormats = map[string]string{
	"":            "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
	"unspecified": "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
	"uri":         "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
	"basic":       "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
}

// DefaultSAMLAttributes are the attributes of a service provider that lists none.
var DefaultSAMLAttributes = []*SAMLAttribute{
	{Name: "urn:oid:0.9.2342.19200300.100.1.3", FriendlyName: "mail", NameFormat: samlAttrFormats["uri"], User: "email"},
	{Name: "urn:oid:2.16.840.1.113730.3.1.241", FriendlyName: "displayName", NameFormat: samlAttrFormats["uri"], User: "name"},
}

func (c *Config) finishSAML(baseDir string) error {
	idp := c.SAML.IdP
	if idp == nil || !idp.Enabled {
		if len(c.SAMLServiceProviders) > 0 {
			return errors.New("saml_service_providers need saml.idp.enabled")
		}
		return nil
	}
	def(&idp.EntityID, c.URL("/saml/metadata"))
	if err := checkEntityID(idp.EntityID); err != nil {
		return fmt.Errorf("saml.idp.entity_id: %w", err)
	}
	def(&idp.KeyType, "rsa")
	if idp.KeyType != "rsa" && idp.KeyType != "ecdsa" {
		return errors.New("saml.idp.key_type is rsa or ecdsa")
	}
	if (idp.KeyFile == "") != (idp.CertificateFile == "") {
		return errors.New("saml.idp: set key_file and certificate_file together")
	}
	if idp.KeyFile == "" {
		idp.KeyFile = filepath.Join(c.Signing.KeysDir, "saml-idp.key")
		idp.CertificateFile = filepath.Join(c.Signing.KeysDir, "saml-idp.crt")
	}
	idp.KeyFile, idp.CertificateFile = absPath(baseDir, idp.KeyFile), absPath(baseDir, idp.CertificateFile)
	for i, p := range idp.PreviousCertificates {
		idp.PreviousCertificates[i] = absPath(baseDir, p)
	}
	def(&idp.AssertionTTL, Duration(5*time.Minute))
	if idp.AssertionTTL.D() < 30*time.Second || idp.AssertionTTL.D() > 10*time.Minute {
		return errors.New("saml.idp.assertion_ttl must be between 30s and 10m")
	}
	c.samlSPs = map[string]*SAMLServiceProvider{}
	for _, sp := range c.SAMLServiceProviders {
		if err := c.finishSAMLSP(sp, baseDir); err != nil {
			return err
		}
		if _, dup := c.samlSPs[sp.EntityID]; dup {
			return fmt.Errorf("duplicate SAML service provider %q", sp.EntityID)
		}
		c.samlSPs[sp.EntityID] = sp
	}
	return nil
}

func (c *Config) finishSAMLSP(sp *SAMLServiceProvider, baseDir string) error {
	if sp == nil || sp.EntityID == "" {
		return errors.New("each SAML service provider needs an entity_id")
	}
	if err := checkEntityID(sp.EntityID); err != nil {
		return fmt.Errorf("SAML service provider %q: entity_id: %w", sp.EntityID, err)
	}
	fail := func(format string, args ...any) error {
		return fmt.Errorf("SAML service provider %s: %s", sp.EntityID, fmt.Sprintf(format, args...))
	}
	switch {
	case sp.MetadataURL != "" && sp.MetadataFile != "":
		return fail("set metadata_url or metadata_file, not both")
	case sp.MetadataURL != "":
		u, err := url.Parse(sp.MetadataURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			return fail("metadata_url must be an absolute https URL")
		}
	case sp.MetadataFile != "":
		sp.MetadataFile = absPath(baseDir, sp.MetadataFile)
	default:
		if len(sp.ACSURLs) == 0 {
			return fail("set acs_urls (or metadata_url / metadata_file)")
		}
		if sp.MetadataSigningCertificateFile != "" {
			return fail("metadata_signing_certificate_file is for metadata_url or metadata_file")
		}
	}
	if sp.MetadataSigningCertificateFile != "" {
		pem, err := readSecretFile(baseDir, sp.MetadataSigningCertificateFile)
		if err != nil {
			return fail("metadata_signing_certificate_file: %v", err)
		}
		sp.metadataSigningCert = pem
	}
	if sp.MetadataURL == "" && sp.MetadataRefresh != 0 {
		return fail("metadata_refresh is for metadata_url")
	}
	def(&sp.MetadataRefresh, Duration(24*time.Hour))
	if sp.MetadataRefresh.D() < 5*time.Minute {
		return fail("metadata_refresh must be at least 5m")
	}
	if sp.CertificateFile != "" {
		if sp.MetadataURL != "" || sp.MetadataFile != "" {
			return fail("certificate_file is for a service provider without metadata (the metadata has its certificates)")
		}
		pem, err := readSecretFile(baseDir, sp.CertificateFile)
		if err != nil {
			return fail("certificate_file: %v", err)
		}
		sp.certificate = pem
	}
	noMetadata := sp.MetadataURL == "" && sp.MetadataFile == ""
	if noMetadata && sp.certificate == "" && (sp.WantAuthnRequestsSigned || sp.EncryptAssertion) {
		return fail("want_authn_requests_signed and encrypt_assertion need the service provider's certificate: metadata or certificate_file")
	}
	for _, a := range sp.ACSURLs {
		if err := checkSAMLEndpoint(a); err != nil {
			return fail("acs_urls: %v", err)
		}
	}
	if sp.SLOURL != "" {
		if !noMetadata {
			return fail("slo_url is for a service provider without metadata (the metadata has its endpoints)")
		}
		if err := checkSAMLEndpoint(sp.SLOURL); err != nil {
			return fail("slo_url: %v", err)
		}
	}
	def(&sp.NameIDFormat, NameIDPersistent)
	if sp.NameIDFormat != NameIDPersistent && sp.NameIDFormat != NameIDEmail {
		return fail("name_id_format is persistent or email")
	}
	if !sp.SignsAssertion() && !sp.SignsResponse() {
		return fail("sign at least one of the assertion and the response")
	}
	if sp.Access == nil || sp.Access.empty() {
		return fail("set access (emails, subjects, domains, groups or any_user: true)")
	}
	if err := sp.Access.normalize(); err != nil {
		return fail("%v", err)
	}
	if sp.RequireACR != "" && c.ACRIndex(sp.RequireACR) < 0 {
		return fail("require_acr %q is not a level in acr.levels", sp.RequireACR)
	}
	if len(sp.DefaultRelayState) > 80 {
		return fail("default_relay_state: at most 80 bytes")
	}
	if sp.DefaultRelayState != "" && !sp.AllowIDPInitiated {
		return fail("default_relay_state is for allow_idp_initiated")
	}
	if len(sp.Attributes) == 0 {
		sp.Attributes = DefaultSAMLAttributes
	}
	seen := map[string]bool{}
	for i, a := range sp.Attributes {
		if a == nil || a.Name == "" || len(a.Name) > 256 || strings.ContainsAny(a.Name, "\x00\r\n") {
			return fail("each attribute needs a name")
		}
		if seen[a.Name] {
			return fail("attribute %q is listed twice", a.Name)
		}
		seen[a.Name] = true
		f, ok := samlAttrFormats[a.NameFormat]
		if !ok && !slices.Contains([]string{samlAttrFormats["uri"], samlAttrFormats["basic"], samlAttrFormats["unspecified"]}, a.NameFormat) {
			return fail("attribute %s: name_format is uri, basic or unspecified", a.Name)
		}
		if ok {
			a.NameFormat = f
		}
		n := 0
		for _, set := range []bool{a.User != "", a.Roles != "", a.Org != "", a.Attribute != "", a.Groups != "", a.UpstreamClaim != "", a.Value != nil} {
			if set {
				n++
			}
		}
		if n != 1 {
			return fail("attribute %s: set exactly one of user, roles, org, attribute, groups, upstream_claim and value", a.Name)
		}
		switch {
		case a.User != "":
			if !slices.Contains([]string{"id", "email", "name", "username"}, a.User) {
				return fail("attribute %s: user is id, email, name or username", a.Name)
			}
		case a.Roles != "":
			if a.Roles != "realm" {
				return fail("attribute %s: roles is realm", a.Name)
			}
		case a.Org != "":
			if !slices.Contains([]string{"id", "slug", "name", "roles"}, a.Org) {
				return fail("attribute %s: org is id, slug, name or roles", a.Name)
			}
			if !c.Organizations.Enabled {
				return fail("attribute %s: org needs organizations.enabled", a.Name)
			}
		default:
			// The claim mapper sources: checked (and their upstream claims kept) as a
			// client's claim mappers are.
			m := &ClaimMapper{Claim: fmt.Sprintf("saml_attribute_%d", i), Attribute: a.Attribute, Groups: a.Groups,
				UpstreamClaim: a.UpstreamClaim, Upstream: a.Upstream, Value: a.Value, Tokens: []string{TokenID}}
			if err := c.finishClaimMappers([]*ClaimMapper{m}, false); err != nil {
				return fail("attribute %s: %v", a.Name, strings.TrimPrefix(err.Error(), "claim "+m.Claim+": "))
			}
			a.mapper = m
		}
		if a.Upstream != "" && a.UpstreamClaim == "" {
			return fail("attribute %s: upstream is for upstream_claim", a.Name)
		}
	}
	def(&sp.Name, sp.EntityID)
	return nil
}

// checkEntityID checks a SAML entity ID: a URI (saml-core §8.3.6) of at most 1024
// characters, absolute.
func checkEntityID(id string) error {
	if len(id) > 1024 || strings.ContainsAny(id, " \t\r\n\x00") {
		return errors.New("must be a URI of at most 1024 characters without spaces")
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme == "" {
		return errors.New("must be an absolute URI")
	}
	return nil
}

// checkSAMLEndpoint checks an endpoint a browser is sent to with a SAML message: https, or
// http on loopback, without userinfo or a fragment.
func checkSAMLEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(raw, "#\"<> ") {
		return fmt.Errorf("%q must be an absolute URL without userinfo or a fragment", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !IsLoopbackHost(u.Hostname())) {
		return fmt.Errorf("%q must be https (http is allowed for loopback addresses only)", raw)
	}
	return nil
}

func absPath(baseDir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

// ---- Gatehouse as a SAML service provider ------------------------------------------------

// UpstreamSAML are the settings of an upstream of type saml: an external SAML identity
// provider (ADFS, Okta, Entra ID, Shibboleth, ...) Gatehouse signs people in at, as a
// service provider.
type UpstreamSAML struct {
	// MetadataURL or MetadataFile is the identity provider's metadata (its endpoints and
	// signing certificates). A URL is fetched over https and refreshed every
	// metadata_refresh; with metadata_signing_certificate_file it must carry a valid
	// signature made with that certificate. A file you checked pins the identity provider.
	MetadataURL                    string   `yaml:"metadata_url"`
	MetadataFile                   string   `yaml:"metadata_file"`
	MetadataSigningCertificateFile string   `yaml:"metadata_signing_certificate_file"`
	MetadataRefresh                Duration `yaml:"metadata_refresh"`
	// IdPEntityID picks the identity provider in metadata that describes several.
	IdPEntityID string `yaml:"idp_entity_id"`
	// EntityID is Gatehouse's entity ID at the identity provider. Default
	// <issuer>/saml/sp/<upstream id> (where its metadata is published).
	EntityID string `yaml:"entity_id"`
	// RequireSigned is what must carry the identity provider's signature: either (the
	// default: the response, or else every assertion), response, assertion or both.
	// Unsigned responses are always refused.
	RequireSigned string `yaml:"require_signed"`
	// Subject is the attribute holding the user's stable, never reassigned ID at the
	// identity provider. Default: the NameID, which must then not be transient.
	Subject string `yaml:"subject"`
	// Email, Name and Groups name the attributes holding the profile. The email is only
	// taken as verified with trust_email.
	Email  string `yaml:"email"`
	Name   string `yaml:"name"`
	Groups string `yaml:"groups"`
	// TrustEmail counts the email attribute as a verified address: only for identity
	// providers that only ever assert addresses their users have confirmed.
	TrustEmail bool `yaml:"trust_email"`
	// SignRequests signs authentication requests. Default true.
	SignRequests *bool `yaml:"sign_requests"`
	// KeyFile and CertificateFile are Gatehouse's service provider key (RSA, PEM) and
	// certificate: it signs requests and decrypts encrypted assertions. Default:
	// saml-sp.key and saml-sp.crt in signing.keys_dir, generated on first start.
	KeyFile         string `yaml:"key_file"`
	CertificateFile string `yaml:"certificate_file"`
	// PreviousKeyFiles are retired keys still tried for decryption after a rotation.
	PreviousKeyFiles []string `yaml:"previous_key_files"`

	metadataSigningCert string
}

// MetadataSigningCertificate is the PEM certificate the metadata must be signed with, or "".
func (s *UpstreamSAML) MetadataSigningCertificate() string { return s.metadataSigningCert }

// SignsRequests reports whether authentication requests are signed.
func (s *UpstreamSAML) SignsRequests() bool { return s.SignRequests == nil || *s.SignRequests }

const UpstreamSAMLType = "saml"

// IsSAML reports whether the upstream is a SAML identity provider.
func (u *Upstream) IsSAML() bool { return u.Type == UpstreamSAMLType }

// SAMLEntityID is Gatehouse's service provider entity ID at a SAML upstream.
func (c *Config) SAMLEntityID(up *Upstream) string {
	if up.SAML != nil && up.SAML.EntityID != "" {
		return up.SAML.EntityID
	}
	return c.URL("/saml/sp/" + up.ID)
}

var samlAttrNameOK = func(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsAny(s, "\x00\r\n")
}

func (up *Upstream) finishSAML(baseDir string) error {
	s := up.SAML
	if s == nil {
		return errors.New("type saml needs saml: (metadata_url or metadata_file)")
	}
	if up.Issuer != "" || up.ClientID != "" || up.ClientSecret != "" || len(up.Scopes) > 0 || up.AuthorizationEndpoint != "" ||
		up.TokenEndpoint != "" || up.UserinfoEndpoint != "" || up.EmailsEndpoint != "" || up.TokenEndpointAuthMethod != "" ||
		up.PKCE != nil || up.Claims != (UpstreamClaims{}) || up.TrustEmail {
		return errors.New("type saml takes its settings under saml: (no issuer, client or OAuth settings)")
	}
	switch {
	case s.MetadataURL != "" && s.MetadataFile != "":
		return errors.New("saml: set metadata_url or metadata_file, not both")
	case s.MetadataURL != "":
		u, err := url.Parse(s.MetadataURL)
		if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
			return errors.New("saml.metadata_url must be an absolute https URL")
		}
		if err := requireHTTPS(s.MetadataURL); err != nil {
			return fmt.Errorf("saml.metadata_url: %w", err)
		}
	case s.MetadataFile != "":
		s.MetadataFile = absPath(baseDir, s.MetadataFile)
	default:
		return errors.New("saml: set metadata_url or metadata_file")
	}
	if s.MetadataSigningCertificateFile != "" {
		pem, err := readSecretFile(baseDir, s.MetadataSigningCertificateFile)
		if err != nil {
			return fmt.Errorf("saml.metadata_signing_certificate_file: %w", err)
		}
		s.metadataSigningCert = pem
	}
	if s.MetadataURL == "" && s.MetadataRefresh != 0 {
		return errors.New("saml.metadata_refresh is for metadata_url")
	}
	def(&s.MetadataRefresh, Duration(24*time.Hour))
	if s.MetadataRefresh.D() < 5*time.Minute {
		return errors.New("saml.metadata_refresh must be at least 5m")
	}
	if s.EntityID != "" {
		if err := checkEntityID(s.EntityID); err != nil {
			return fmt.Errorf("saml.entity_id: %w", err)
		}
	}
	def(&s.RequireSigned, "either")
	if !slices.Contains([]string{"either", "response", "assertion", "both"}, s.RequireSigned) {
		return errors.New("saml.require_signed is either, response, assertion or both")
	}
	for name, v := range map[string]string{"subject": s.Subject, "email": s.Email, "name": s.Name, "groups": s.Groups} {
		if v != "" && !samlAttrNameOK(v) {
			return fmt.Errorf("saml.%s: an attribute name", name)
		}
	}
	if s.Subject != "" && (s.Subject == s.Email || strings.Contains(strings.ToLower(s.Subject), "mail")) {
		return errors.New("saml.subject: use the identity provider's stable account ID, not an email, which can change hands")
	}
	if s.TrustEmail && s.Email == "" {
		return errors.New("saml.trust_email needs saml.email")
	}
	if (s.KeyFile == "") != (s.CertificateFile == "") {
		return errors.New("saml: set key_file and certificate_file together")
	}
	s.KeyFile, s.CertificateFile = absPath(baseDir, s.KeyFile), absPath(baseDir, s.CertificateFile)
	for i, p := range s.PreviousKeyFiles {
		s.PreviousKeyFiles[i] = absPath(baseDir, p)
	}
	return nil
}
