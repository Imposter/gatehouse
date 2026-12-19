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
	// SAML identity provider: Gatehouse as a SAML 2.0 identity provider, which the
	// applications under saml_service_providers sign people in with.
	IdP *SAMLIdP `yaml:"idp" docs:"saml.md#gatehouse-as-an-identity-provider"`
}

// SAMLIdP is the realm's SAML identity provider.
type SAMLIdP struct {
	// Enabled: Turns on the SAML identity provider, its metadata and its sign-in and logout
	// endpoints under <issuer>/saml. Service providers can only be listed when it is on.
	Enabled bool `yaml:"enabled" docs:"saml.md#gatehouse-as-an-identity-provider"`
	// Entity ID: The URI that names Gatehouse to service providers, at most 1024
	// characters. Empty means <issuer>/saml/metadata, where the metadata is published.
	EntityID string `yaml:"entity_id" example:"https://auth.example.com/saml/metadata" advanced:"true"`
	// Signing key type: The kind of signing key generated when no key file is set: rsa
	// (RSA-3072 with RSA-SHA256, which every service provider accepts) or ecdsa (P-256 with
	// ECDSA-SHA256).
	KeyType string `yaml:"key_type" default:"rsa" advanced:"true"`
	// Signing key file: A signing key of your own (PKCS#8 or PKCS#1 PEM), set together with
	// its certificate file. Empty means saml-idp.key in signing.keys_dir, generated with a
	// self-signed certificate on first start.
	KeyFile string `yaml:"key_file" example:"/etc/gatehouse/saml-idp.key" advanced:"true"`
	// Signing certificate file: The X.509 certificate (PEM) of the signing key file, set
	// together with it. Empty means saml-idp.crt in signing.keys_dir, generated on first
	// start.
	CertificateFile string `yaml:"certificate_file" example:"/etc/gatehouse/saml-idp.crt" advanced:"true"`
	// Previous certificates: Retired signing certificates (PEM files) still published in the
	// metadata after a key rotation, so service providers that refresh it trust the new key
	// before the old one goes.
	PreviousCertificates []string `yaml:"previous_certificates" advanced:"true"`
	// Assertion lifetime: How long a signed assertion may be presented to a service provider.
	// Keep it short, especially with IdP-initiated sign-in.
	AssertionTTL Duration `yaml:"assertion_ttl" default:"5m" min:"30s" max:"10m" advanced:"true"`
}

// SAMLServiceProvider is an application that signs people in with Gatehouse over SAML.
type SAMLServiceProvider struct {
	// Entity ID: The service provider's entity ID, an absolute URI of at most 1024
	// characters, as its metadata or its own settings give it. Each service provider needs a
	// different one.
	EntityID string `yaml:"entity_id" json:"entity_id" example:"https://wiki.example.com/saml/metadata"`
	// Name: The application's name, shown on the sign-in page. Empty means the entity ID.
	Name string `yaml:"name" json:"name,omitempty" example:"Wiki"`
	// ACS URLs: The assertion consumer service URLs responses may be posted to, compared
	// exactly. With metadata, only its endpoints also listed here are used; empty means every
	// HTTP-POST endpoint of the metadata.
	//
	// Required when the service provider has no metadata. Each must be https, or http on a
	// loopback address.
	ACSURLs []string `yaml:"acs_urls" json:"acs_urls,omitempty"`
	// Single logout URL: The service provider's single logout endpoint (HTTP-Redirect
	// binding). Only for a service provider without metadata: metadata lists its own
	// endpoints.
	SLOURL string `yaml:"slo_url" json:"slo_url,omitempty" example:"https://wiki.example.com/saml/slo" docs:"saml.md#single-logout"`
	// Metadata URL: An https URL of the service provider's SAML metadata (its endpoints and
	// certificates), fetched without reaching private addresses and refreshed regularly. Set
	// this or a metadata file, not both.
	MetadataURL string `yaml:"metadata_url" json:"metadata_url,omitempty" example:"https://wiki.example.com/saml/metadata"`
	// Metadata file: A file with the service provider's SAML metadata (its endpoints and
	// certificates). Set this or a metadata URL, not both.
	MetadataFile string `yaml:"metadata_file" json:"metadata_file,omitempty" example:"/etc/gatehouse/wiki-metadata.xml"`
	// Metadata signing certificate file: A certificate (PEM) the metadata must carry a valid
	// signature from. Only with a metadata URL or file; empty means the metadata needn't be
	// signed.
	MetadataSigningCertificateFile string `yaml:"metadata_signing_certificate_file" json:"-" example:"/etc/gatehouse/wiki-metadata.crt" advanced:"true"`
	// Metadata refresh interval: How often metadata from a metadata URL is fetched again.
	// Only with a metadata URL.
	MetadataRefresh Duration `yaml:"metadata_refresh" json:"metadata_refresh,omitempty" default:"24h" min:"5m" advanced:"true"`
	// Certificate file: The service provider's certificate (PEM) when it publishes no
	// metadata. It verifies signed requests and, with encrypted assertions, is encrypted to.
	CertificateFile string `yaml:"certificate_file" json:"-" example:"/etc/gatehouse/wiki.crt"`
	// NameID format: The subject's NameID: persistent (an opaque ID for the user that differs
	// at each service provider) or email (the user's verified address, which can change:
	// only for service providers that need it).
	NameIDFormat string `yaml:"name_id_format" json:"name_id_format,omitempty" default:"persistent"`
	// Attributes: The attributes the assertions carry, each with the name the service
	// provider expects and where its values come from. Empty means mail and displayName.
	Attributes []*SAMLAttribute `yaml:"attributes" json:"attributes,omitempty" docs:"saml.md#gatehouse-as-an-identity-provider"`
	// Access: Who may sign in to the service provider: emails, subjects, domains, groups or
	// any user, as for clients. Required.
	Access *Access `yaml:"access" json:"access,omitempty" docs:"configuration.md#roles-and-access-rules"`
	// Required ACR level: An acr level (from acr.levels) every sign-in to the service
	// provider must reach, with step-up when needed. Empty means no particular level.
	RequireACR string `yaml:"require_acr" json:"require_acr,omitempty" example:"mfa" needs:"acr" docs:"configuration.md#acr-levels-and-step-up"`
	// Sign assertions: Signs each assertion. At least one of the assertion and the response
	// must be signed.
	SignAssertion *bool `yaml:"sign_assertion" json:"sign_assertion,omitempty" default:"true" advanced:"true"`
	// Sign responses: Signs each response. At least one of the assertion and the response
	// must be signed.
	SignResponse *bool `yaml:"sign_response" json:"sign_response,omitempty" default:"true" advanced:"true"`
	// Encrypt assertions: Encrypts assertions to the service provider's encryption
	// certificate (AES-256-GCM, the key wrapped with RSA-OAEP). Needs its metadata or
	// certificate file.
	EncryptAssertion bool `yaml:"encrypt_assertion" json:"encrypt_assertion,omitempty"`
	// Require signed requests: Refuses authentication requests without a valid signature
	// from the service provider. Needs its metadata or certificate file.
	WantAuthnRequestsSigned bool `yaml:"want_authn_requests_signed" json:"want_authn_requests_signed,omitempty"`
	// Allow IdP-initiated sign-in: Lets a sign-in start at Gatehouse
	// (<issuer>/saml/sso/start?sp=...) with an unsolicited response. Leave it off unless the
	// service provider needs it: such responses allow login CSRF and replay.
	AllowIDPInitiated bool `yaml:"allow_idp_initiated" json:"allow_idp_initiated,omitempty" docs:"saml.md#idp-initiated-sign-in"`
	// Default relay state: The RelayState sent with an IdP-initiated sign-in that names none,
	// at most 80 bytes. Only with IdP-initiated sign-in allowed.
	DefaultRelayState string `yaml:"default_relay_state" json:"default_relay_state,omitempty" example:"/" docs:"saml.md#idp-initiated-sign-in"`
	// Theme: The theme of the sign-in pages for this service provider. Empty means ui.theme.
	Theme string `yaml:"theme" json:"theme,omitempty" docs:"theming.md#choosing-a-theme"`

	metadataSigningCert string
	certificate         string
}

// SAMLAttribute is one attribute of the assertions for a service provider: Name (as the
// service provider expects it), and where its values come from. Exactly one of User,
// Roles, Org, Attribute, Groups, UpstreamClaim and Value is set; the last four are the
// sources of claim mappers.
type SAMLAttribute struct {
	// Name: The attribute's name as the service provider expects it, such as a URN or
	// displayName. Each name may be listed once.
	Name string `yaml:"name" json:"name" example:"urn:oid:0.9.2342.19200300.100.1.3"`
	// Friendly name: A readable name sent alongside the attribute's name, such as mail.
	// Empty sends none.
	FriendlyName string `yaml:"friendly_name" json:"friendly_name,omitempty" example:"mail"`
	// Name format: How the service provider reads the name: uri, basic or unspecified (or
	// the full urn:oasis:names:tc:SAML:2.0:attrname-format URN). Empty means unspecified.
	NameFormat string `yaml:"name_format" json:"name_format,omitempty" advanced:"true"`
	// User field: Takes the value from the user: id, email (only when verified), name or
	// username (the email's local part). Set one value source per attribute.
	User string `yaml:"user" json:"user,omitempty" example:"email"`
	// Roles: Set to realm to send the user's realm roles. Set one value source per
	// attribute.
	Roles string `yaml:"roles" json:"roles,omitempty" example:"realm"`
	// Organization field: Takes the value from the organization the sign-in is for: id, slug,
	// name or roles. Set one value source per attribute.
	Org string `yaml:"org" json:"org,omitempty" example:"slug" needs:"organizations" docs:"organizations.md"`
	// User attribute: Takes the value from a custom user attribute, by its name under
	// attributes. Set one value source per attribute.
	Attribute string `yaml:"attribute" json:"attribute,omitempty" example:"department" needs:"attributes" docs:"configuration.md#custom-user-attributes"`
	// Groups: Sends the user's groups: names or paths. Set one value source per attribute.
	Groups string `yaml:"groups" json:"groups,omitempty" example:"paths" docs:"configuration.md#claim-mappers"`
	// Upstream claim: Takes the value from a claim the user's upstream gave at their last
	// sign-in through it. Set one value source per attribute.
	UpstreamClaim string `yaml:"upstream_claim" json:"upstream_claim,omitempty" needs:"upstreams" docs:"configuration.md#claim-mappers"`
	// Upstream: Limits the upstream claim to the sign-ins through this upstream, by its ID.
	// Only with an upstream claim; empty means any upstream.
	Upstream string `yaml:"upstream" json:"upstream,omitempty" needs:"upstreams"`
	// Value: A constant value: a string, number, boolean or list of strings. Set one value
	// source per attribute.
	Value any `yaml:"value" json:"value,omitempty"`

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
	// Metadata URL: An https URL of the identity provider's SAML metadata (its endpoints and
	// signing certificates), refreshed regularly. Set this or a metadata file, not both.
	MetadataURL string `yaml:"metadata_url" example:"https://idp.example.com/saml/metadata" docs:"saml.md#gatehouse-as-a-service-provider-saml-upstreams"`
	// Metadata file: A file with the identity provider's SAML metadata. A file you have
	// checked pins the identity provider. Set this or a metadata URL, not both.
	MetadataFile string `yaml:"metadata_file" example:"/etc/gatehouse/idp-metadata.xml"`
	// Metadata signing certificate file: A certificate (PEM) the metadata must carry a valid
	// signature from. Empty means the metadata needn't be signed.
	MetadataSigningCertificateFile string `yaml:"metadata_signing_certificate_file" example:"/etc/gatehouse/idp-metadata.crt" advanced:"true"`
	// Metadata refresh interval: How often metadata from the metadata URL is fetched again.
	// Only with a metadata URL.
	MetadataRefresh Duration `yaml:"metadata_refresh" default:"24h" min:"5m" advanced:"true"`
	// Identity provider entity ID: Picks the identity provider, by entity ID, in metadata
	// that describes several. Empty when the metadata has only one.
	IdPEntityID string `yaml:"idp_entity_id" example:"https://idp.example.com" advanced:"true"`
	// Entity ID: Gatehouse's entity ID at the identity provider, an absolute URI. Empty means
	// <issuer>/saml/sp/<upstream id>, where Gatehouse's metadata for it is published.
	EntityID string `yaml:"entity_id" example:"https://auth.example.com/saml/sp/corp" advanced:"true"`
	// Required signatures: What must carry the identity provider's signature: either (the
	// response, or else every assertion), response, assertion or both. Unsigned responses
	// are always refused.
	RequireSigned string `yaml:"require_signed" default:"either" advanced:"true"`
	// Subject attribute: The attribute holding the user's stable, never reassigned ID at the
	// identity provider, never an email. Empty means the NameID, which must then not be
	// transient.
	Subject string `yaml:"subject" example:"employeeID"`
	// Email attribute: The attribute holding the user's email address. It is only taken as
	// verified with trusted emails on.
	Email string `yaml:"email" example:"mail"`
	// Name attribute: The attribute holding the user's display name.
	Name string `yaml:"name" example:"displayName"`
	// Groups attribute: The attribute holding the user's groups, kept as the groups upstream
	// claim for claim mappers.
	Groups string `yaml:"groups" example:"memberOf" docs:"configuration.md#claim-mappers"`
	// Trust emails: Counts the email attribute as a verified address. Only for identity
	// providers that only ever assert addresses their users have confirmed; needs the email
	// attribute.
	TrustEmail bool `yaml:"trust_email"`
	// Sign requests: Signs the authentication requests sent to the identity provider.
	SignRequests *bool `yaml:"sign_requests" default:"true" advanced:"true"`
	// Service provider key file: Gatehouse's own RSA key (PEM), which signs requests and
	// decrypts assertions; set with its certificate file. Empty means saml-sp.key in
	// signing.keys_dir, generated on first start.
	KeyFile string `yaml:"key_file" example:"/etc/gatehouse/saml-sp.key" advanced:"true"`
	// Service provider certificate file: The certificate (PEM) of the service provider key
	// file, set together with it. Empty means saml-sp.crt in signing.keys_dir, generated on
	// first start.
	CertificateFile string `yaml:"certificate_file" example:"/etc/gatehouse/saml-sp.crt" advanced:"true"`
	// Previous key files: Retired service provider keys (PEM files) still tried for
	// decrypting assertions after a key rotation.
	PreviousKeyFiles []string `yaml:"previous_key_files" advanced:"true"`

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
