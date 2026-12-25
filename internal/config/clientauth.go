package config

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Imposter/gatehouse/internal/keys"
)

// Client authentication methods (RFC 6749, RFC 7523, RFC 8705). client_secret_jwt (a JWT
// signed with the shared secret) is deliberately missing.
const (
	AuthNone            = "none"
	AuthSecretBasic     = "client_secret_basic"
	AuthSecretPost      = "client_secret_post"
	AuthPrivateKeyJWT   = "private_key_jwt"
	AuthTLS             = "tls_client_auth"
	AuthSelfSignedTLS   = "self_signed_tls_client_auth"
	GrantAuthCode       = "authorization_code"
	GrantRefresh        = "refresh_token"
	GrantClientCreds    = "client_credentials"
	GrantTokenExchange  = "urn:ietf:params:oauth:grant-type:token-exchange" // RFC 8693
	GrantDeviceCode     = "urn:ietf:params:oauth:grant-type:device_code"    // RFC 8628
	GrantCIBA           = "urn:openid:params:grant-type:ciba"               // OpenID Connect CIBA
	authSecretJWTRefuse = "client_secret_jwt"
)

// MTLS is how client certificates reach Gatehouse. Gatehouse speaks plain HTTP behind a TLS
// proxy, so the proxy asks for the certificate and passes it on in a header. The header is
// read only from a trusted proxy (trusted_proxies), which must also remove any copy of it
// the client sent.
type MTLS struct {
	// Client certificate header: The header your TLS proxy puts the client's certificate in;
	// setting it turns client certificates on. Read only from trusted_proxies, which must
	// remove any copy the client sent.
	//
	// Accepted forms: PEM, URL-encoded PEM (nginx's $ssl_client_escaped_cert), base64 DER,
	// RFC 9440 (:base64:) or Envoy's X-Forwarded-Client-Cert (its Cert= field).
	ClientCertHeader string `yaml:"client_cert_header" example:"X-Client-Cert" docs:"configuration.md#mtls-client-certificates"`
	// CA certificates file: A PEM file of the CA certificates that tls_client_auth clients'
	// certificates must chain to. Gatehouse checks the chain itself, so the proxy may accept
	// any certificate. Needs client_cert_header.
	CAFile string `yaml:"ca_file" example:"/etc/gatehouse/client-ca.pem"`

	roots *x509.CertPool
}

// Enabled reports whether client certificates can reach Gatehouse.
func (m *MTLS) Enabled() bool { return m.ClientCertHeader != "" }

// Roots are the CA certificates of ca_file, or nil.
func (m *MTLS) Roots() *x509.CertPool { return m.roots }

func (m *MTLS) finish(baseDir string, trusted int) error {
	if m.ClientCertHeader == "" {
		if m.CAFile != "" {
			return errors.New("mtls.ca_file needs mtls.client_cert_header")
		}
		return nil
	}
	if strings.ContainsAny(m.ClientCertHeader, " :\t") {
		return errors.New("mtls.client_cert_header: not a header name")
	}
	if trusted == 0 {
		return errors.New("mtls.client_cert_header is read only from trusted_proxies: list the TLS proxy there")
	}
	if m.CAFile != "" {
		path := m.CAFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("mtls.ca_file: %w", err)
		}
		m.roots = x509.NewCertPool()
		if !m.roots.AppendCertsFromPEM(raw) {
			return errors.New("mtls.ca_file: no PEM certificates found")
		}
		m.CAFile = path
	}
	return nil
}

// Credentials let a resource server authenticate to Gatehouse (to the introspection
// endpoint) with HTTP Basic or client_secret_post.
type Credentials struct {
	// Introspection client ID: The client ID the resource server authenticates with at the
	// introspection endpoint. Unique, not a URL and not any client's ID.
	ClientID string `yaml:"client_id" json:"client_id,omitempty" example:"notes-api" docs:"resource-servers.md#introspection"`
	// Secret hash: The SHA-256 hash of the resource server's secret, as `gatehouse secret`
	// prints it ("sha256:" and hex). Set this or secret_file.
	SecretHash string `yaml:"secret_hash" json:"-" file:"secret_file"`
	// Secret file: A file holding the resource server's secret itself, in place of
	// secret_hash. Only in the config file; relative paths are from its directory.
	SecretFile string `yaml:"secret_file" json:"-" example:"/run/secrets/notes-api-secret"`

	digest []byte
}

// Check compares a presented secret in constant time.
func (c *Credentials) Check(secret string) bool {
	return checkDigest(c.digest, secret)
}

// Public reports whether the client has no secret (PKCE only).
func (c *Client) Public() bool { return c.authMethod == AuthNone }

// CheckSecret compares a presented secret with the configured one in constant time.
func (c *Client) CheckSecret(secret string) bool { return checkDigest(c.secretDigest, secret) }

// AuthMethods are the token endpoint authentication methods the client may use.
func (c *Client) AuthMethods() []string {
	if c.TokenEndpointAuthMethod == "" && c.secretDigest != nil {
		return []string{AuthSecretBasic, AuthSecretPost}
	}
	return []string{c.authMethod}
}

// KeySet is the client's inline jwks, or nil.
func (c *Client) KeySet() *jose.JSONWebKeySet { return c.jwks }

// AllowsGrant reports whether the client may use a grant type.
func (c *Client) AllowsGrant(gt string) bool { return slices.Contains(c.GrantTypes, gt) }

// TLSIdentity is the certificate identity a tls_client_auth client is registered with: the
// metadata name (tls_client_auth_subject_dn, ..._san_dns and so on) and its value.
func (c *Client) TLSIdentity() (kind, value string) {
	for _, f := range c.tlsFields() {
		if *f.v != "" {
			return f.name, *f.v
		}
	}
	return "", ""
}

type tlsField struct {
	name string
	v    *string
}

func (c *Client) tlsFields() []tlsField {
	return []tlsField{
		{"tls_client_auth_subject_dn", &c.TLSClientAuthSubjectDN},
		{"tls_client_auth_san_dns", &c.TLSClientAuthSANDNS},
		{"tls_client_auth_san_uri", &c.TLSClientAuthSANURI},
		{"tls_client_auth_san_ip", &c.TLSClientAuthSANIP},
		{"tls_client_auth_san_email", &c.TLSClientAuthSANEmail},
	}
}

func checkDigest(digest []byte, secret string) bool {
	if digest == nil || secret == "" {
		return false
	}
	sum := sha256.Sum256([]byte(secret))
	return subtleEqual(sum[:], digest)
}

// readDigest reads secret_hash or secret_file into a SHA-256 digest (nil for neither).
func readDigest(baseDir, hash, file string) ([]byte, error) {
	switch {
	case hash != "" && file != "":
		return nil, errors.New("set secret_hash or secret_file, not both")
	case hash != "":
		return parseDigest(hash)
	case file != "":
		s, err := readSecretFile(baseDir, file)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(s))
		return sum[:], nil
	}
	return nil, nil
}

// ParseJWKSURI checks a jwks_uri: an absolute https URL without userinfo or fragment.
func ParseJWKSURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("jwks_uri must be an https URL without userinfo or a fragment")
	}
	return nil
}

// finishClientAuth checks how a configured client authenticates and which grants it uses.
func (c *Config) finishClientAuth(cl *Client) error {
	if len(cl.GrantTypes) == 0 {
		cl.GrantTypes = []string{GrantAuthCode, GrantRefresh}
	}
	seen := map[string]bool{}
	for _, g := range cl.GrantTypes {
		switch g {
		case GrantAuthCode, GrantRefresh, GrantClientCreds, GrantTokenExchange, GrantDeviceCode, GrantCIBA:
		default:
			return fmt.Errorf("grant_types: %q is not supported (authorization_code, refresh_token, client_credentials, %s, %s, %s)", g, GrantTokenExchange, GrantDeviceCode, GrantCIBA)
		}
		if seen[g] {
			return fmt.Errorf("grant_types: %s is listed twice", g)
		}
		seen[g] = true
	}
	if seen[GrantRefresh] && !seen[GrantAuthCode] && !seen[GrantDeviceCode] && !seen[GrantCIBA] {
		return errors.New("grant_types: refresh_token needs authorization_code, the device code grant or CIBA")
	}
	if cl.JWKS != nil {
		raw, err := json.Marshal(cl.JWKS)
		if err != nil {
			return fmt.Errorf("jwks: %w", err)
		}
		if cl.jwks, err = keys.ParseClientJWKS(raw); err != nil {
			return fmt.Errorf("jwks: %w", err)
		}
	}
	if cl.JWKSURI != "" {
		if cl.jwks != nil {
			return errors.New("set jwks or jwks_uri, not both")
		}
		if err := ParseJWKSURI(cl.JWKSURI); err != nil {
			return err
		}
	}
	hasKeys := cl.jwks != nil || cl.JWKSURI != ""
	var tlsSet []string
	for _, f := range cl.tlsFields() {
		if *f.v = strings.TrimSpace(*f.v); *f.v != "" {
			tlsSet = append(tlsSet, f.name)
		}
	}
	m := cl.TokenEndpointAuthMethod
	if m == "" {
		switch {
		case cl.secretDigest != nil:
			m = AuthSecretBasic // client_secret_post is accepted as well
		case len(tlsSet) > 0:
			m = AuthTLS
		case hasKeys:
			m = AuthPrivateKeyJWT
		default:
			m = AuthNone
		}
	}
	if (m == AuthSecretBasic || m == AuthSecretPost) != (cl.secretDigest != nil) {
		if cl.secretDigest == nil {
			return fmt.Errorf("token_endpoint_auth_method %s needs secret_hash or secret_file", m)
		}
		return fmt.Errorf("token_endpoint_auth_method %s takes no secret", m)
	}
	if hasKeys && m != AuthPrivateKeyJWT && m != AuthSelfSignedTLS {
		return fmt.Errorf("jwks and jwks_uri are for private_key_jwt and self_signed_tls_client_auth, not %s", m)
	}
	if len(tlsSet) > 0 && m != AuthTLS {
		return fmt.Errorf("%s is for tls_client_auth, not %s", tlsSet[0], m)
	}
	switch m {
	case AuthNone, AuthSecretBasic, AuthSecretPost:
	case AuthPrivateKeyJWT:
		if !hasKeys {
			return errors.New("private_key_jwt needs jwks or jwks_uri: the client's public keys")
		}
	case AuthSelfSignedTLS:
		if !hasKeys {
			return errors.New("self_signed_tls_client_auth needs jwks or jwks_uri holding the client's certificate keys")
		}
		if !c.MTLS.Enabled() {
			return errors.New("self_signed_tls_client_auth needs mtls.client_cert_header")
		}
	case AuthTLS:
		if len(tlsSet) != 1 {
			return errors.New("tls_client_auth needs exactly one of tls_client_auth_subject_dn, _san_dns, _san_uri, _san_ip, _san_email")
		}
		if !c.MTLS.Enabled() || c.MTLS.roots == nil {
			return errors.New("tls_client_auth needs mtls.client_cert_header and mtls.ca_file (the CAs its certificate must chain to)")
		}
		if cl.TLSClientAuthSANIP != "" && net.ParseIP(cl.TLSClientAuthSANIP) == nil {
			return errors.New("tls_client_auth_san_ip is not an IP address")
		}
	case authSecretJWTRefuse:
		return errors.New("client_secret_jwt is not supported (it signs with the shared secret); use private_key_jwt")
	default:
		return fmt.Errorf("token_endpoint_auth_method %q is not supported", m)
	}
	cl.authMethod = m
	if cl.CertificateBoundTokens {
		if m == AuthNone {
			return errors.New("tls_client_certificate_bound_access_tokens needs a confidential client")
		}
		if !c.MTLS.Enabled() {
			return errors.New("tls_client_certificate_bound_access_tokens needs mtls.client_cert_header")
		}
	}
	if cl.RequireSignedRequestObject && !hasKeys {
		return errors.New("require_signed_request_object needs jwks or jwks_uri: the keys its request objects are signed with")
	}
	if cl.RequirePAR && !seen[GrantAuthCode] {
		return errors.New("require_pushed_authorization_requests is for clients with the authorization_code grant")
	}
	// (A CIBA client's authentication requests are signed requests too: CIBA Core §7.1.1.)
	if cl.RequireSignedRequestObject && !seen[GrantAuthCode] && !seen[GrantCIBA] {
		return errors.New("require_signed_request_object is for clients with the authorization_code grant or CIBA")
	}
	if seen[GrantClientCreds] {
		if m == AuthNone {
			return errors.New("client_credentials is for confidential clients only: give the client a secret, keys or a certificate")
		}
		if len(cl.Resources) == 0 {
			return errors.New("client_credentials needs resources: the APIs the client may call")
		}
	}
	if err := cl.finishPKCE(seen, m); err != nil {
		return err
	}
	if err := cl.finishBackchannel(seen, m); err != nil {
		return err
	}
	if seen[GrantTokenExchange] {
		if m == AuthNone {
			return errors.New("token exchange is for confidential clients only: give the client a secret, keys or a certificate")
		}
		if cl.TokenExchange == nil {
			return errors.New("the token exchange grant needs token_exchange: which clients' tokens it may exchange, for which resources")
		}
	} else if cl.TokenExchange != nil {
		return fmt.Errorf("token_exchange needs %s in grant_types", GrantTokenExchange)
	}
	return nil
}

// TokenExchange is a client's token exchange policy (RFC 8693). Nothing is allowed unless
// listed here.
type TokenExchange struct {
	// From clients: The client IDs whose users' tokens this client may exchange for new
	// ones. Required: each must be a configured client.
	FromClients []string `yaml:"from_clients" json:"from_clients,omitempty" docs:"configuration.md#token-exchange"`
	// For resources: The resource URLs the new tokens may be for. Required: each must be a
	// configured resource, and in the client's resources when it lists any.
	Resources []string `yaml:"resources" json:"resources,omitempty"`
	// Impersonation: Allows an exchange without an actor_token. The new token is then the
	// user's own, with no act claim saying this client acts for them.
	Impersonation bool `yaml:"impersonation" json:"impersonation,omitempty" advanced:"true"`
}

// finishTokenExchange checks a client's token_exchange policy, once every client and
// resource is known.
func (c *Config) finishTokenExchange(cl *Client) error {
	x := cl.TokenExchange
	if x == nil {
		return nil
	}
	if len(x.FromClients) == 0 {
		return errors.New("token_exchange.from_clients is empty: list the clients whose tokens may be exchanged")
	}
	for _, id := range x.FromClients {
		if c.clients[id] == nil {
			return fmt.Errorf("token_exchange.from_clients: %q is not a configured client", id)
		}
	}
	if len(x.Resources) == 0 {
		return errors.New("token_exchange.resources is empty: list the resources the new tokens may be for")
	}
	for i, res := range x.Resources {
		u, err := CanonicalURL(res)
		if err != nil || c.resources[u] == nil {
			return fmt.Errorf("token_exchange.resources: %q is not configured", res)
		}
		if len(cl.Resources) > 0 && !slices.Contains(cl.Resources, u) {
			return fmt.Errorf("token_exchange.resources: %s is not in the client's resources", u)
		}
		x.Resources[i] = u
	}
	return nil
}

// finishIntrospection checks the resources' introspection credentials.
func (c *Config) finishIntrospection(baseDir string) error {
	c.introspectors = map[string]string{}
	for _, r := range c.Resources {
		if err := c.finishIntrospector(r, baseDir); err != nil {
			return err
		}
	}
	return nil
}

// finishIntrospector checks one resource's introspection credentials and records its
// client_id, which must be unique and no client's.
func (c *Config) finishIntrospector(r *Resource, baseDir string) error {
	cr := r.Introspection
	if cr == nil {
		return nil
	}
	if cr.ClientID == "" {
		return fmt.Errorf("resource %s: introspection needs a client_id", r.URL)
	}
	if strings.Contains(cr.ClientID, "://") || c.clients[cr.ClientID] != nil {
		return fmt.Errorf("resource %s: introspection client_id %q must not be a URL or a client's ID", r.URL, cr.ClientID)
	}
	if other, dup := c.introspectors[cr.ClientID]; dup {
		return fmt.Errorf("resources %s and %s have the same introspection client_id", other, r.URL)
	}
	d, err := readDigest(baseDir, cr.SecretHash, cr.SecretFile)
	if err != nil {
		return fmt.Errorf("resource %s: introspection: %w", r.URL, err)
	}
	if d == nil {
		return fmt.Errorf("resource %s: introspection needs secret_hash or secret_file", r.URL)
	}
	cr.digest = d
	c.introspectors[cr.ClientID] = r.URL
	return nil
}

// IntrospectingResource returns the resource whose introspection client_id is id, or nil.
func (c *Config) IntrospectingResource(id string) *Resource {
	if u, ok := c.introspectors[id]; ok {
		return c.resources[u]
	}
	return nil
}

// PKCE settings of a client.
const (
	PKCERequired = "required"
	PKCEOptional = "optional"
)

// finishPKCE checks the client's pkce setting: optional is only for confidential clients
// with the authorization_code grant.
func (cl *Client) finishPKCE(seen map[string]bool, authMethod string) error {
	switch cl.PKCE {
	case "", PKCERequired: // empty means required
	case PKCEOptional:
		if authMethod == AuthNone {
			return errors.New("pkce: optional is for confidential clients only: a public client must send a PKCE challenge (give the client a secret, keys or a certificate, or use required)")
		}
		if !seen[GrantAuthCode] {
			return errors.New("pkce: optional is for clients with the authorization_code grant")
		}
	default:
		return fmt.Errorf("pkce: %q is not supported (required or optional)", cl.PKCE)
	}
	return nil
}

// AllowsNoPKCE reports whether the client may make authorization requests without a PKCE
// challenge (pkce: optional).
func (cl *Client) AllowsNoPKCE() bool { return cl.PKCE == PKCEOptional }

// finishBackchannel checks the client's back-channel logout and CIBA settings.
func (cl *Client) finishBackchannel(seen map[string]bool, authMethod string) error {
	if cl.BackchannelLogoutURI != "" {
		// Only a sign-in through the authorization code grant makes a session that hands the
		// client ID tokens with a sid.
		if !seen[GrantAuthCode] {
			return errors.New("backchannel_logout_uri is for clients with the authorization_code grant")
		}
		if err := ValidateNotificationURI(cl.BackchannelLogoutURI); err != nil {
			return fmt.Errorf("backchannel_logout_uri: %w", err)
		}
	} else if cl.BackchannelLogoutSessionRequired {
		return errors.New("backchannel_logout_session_required needs backchannel_logout_uri")
	}
	if !seen[GrantCIBA] {
		if cl.BackchannelTokenDeliveryMode != "" || cl.BackchannelClientNotificationEndpoint != "" || cl.CIBARequireRecentLogin || cl.CIBARequireMFA {
			return fmt.Errorf("backchannel_token_delivery_mode, backchannel_client_notification_endpoint and ciba_require_* need %s in grant_types", GrantCIBA)
		}
		return nil
	}
	// CIBA Core §4: the client authenticates at the backchannel authentication endpoint.
	if authMethod == AuthNone {
		return errors.New("CIBA is for confidential clients only: give the client a secret, keys or a certificate")
	}
	switch cl.BackchannelTokenDeliveryMode {
	case "":
		cl.BackchannelTokenDeliveryMode = "poll"
	case "poll", "ping":
	case "push":
		return errors.New("backchannel_token_delivery_mode push is not supported (FAPI-CIBA does not allow it): use poll or ping")
	default:
		return fmt.Errorf("backchannel_token_delivery_mode %q is not supported (poll or ping)", cl.BackchannelTokenDeliveryMode)
	}
	if cl.BackchannelTokenDeliveryMode == "ping" {
		if cl.BackchannelClientNotificationEndpoint == "" {
			return errors.New("backchannel_token_delivery_mode ping needs backchannel_client_notification_endpoint")
		}
		if err := ValidateNotificationURI(cl.BackchannelClientNotificationEndpoint); err != nil {
			return fmt.Errorf("backchannel_client_notification_endpoint: %w", err)
		}
	} else if cl.BackchannelClientNotificationEndpoint != "" {
		return errors.New("backchannel_client_notification_endpoint is for ping mode")
	}
	return nil
}
