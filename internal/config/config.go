// Package config loads Gatehouse's YAML configuration.
//
// Values may reference environment variables as ${NAME}. Secrets can be read from files
// (client_secret_file, secret_file, admin.token_file, smtp.password_file,
// redis.password_file), for Docker secrets.
package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgconn"
	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that reads "10m" style strings from YAML.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) D() time.Duration { return time.Duration(d) }

// MarshalYAML writes a duration the way it is configured (for the console's settings view).
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// Access says which users may use a client or resource. A user matches if their
// Gatehouse user ID or upstream subject is in Subjects, their verified email (or its
// domain) is listed, or they are a member of one of Groups (directly, or through a group
// nested under it). AnyUser lets every user who can sign in upstream through.
type Access struct {
	Emails   []string `yaml:"emails" json:"emails,omitempty"`
	Subjects []string `yaml:"subjects" json:"subjects,omitempty"`
	Domains  []string `yaml:"domains" json:"domains,omitempty"`
	Groups   []string `yaml:"groups" json:"groups,omitempty"`
	AnyUser  bool     `yaml:"any_user" json:"any_user,omitempty"`
}

func (a *Access) empty() bool {
	return a == nil || (!a.AnyUser && len(a.Emails) == 0 && len(a.Subjects) == 0 && len(a.Domains) == 0 && len(a.Groups) == 0)
}

// Subject is what access rules know about a user. IDs are the user's Gatehouse ID and,
// for each provider sign-in they have now, "<upstream>:<sub>" (a bare provider sub would
// match the same value at any provider). EmailVerified must be true for email rules.
// Groups are the names of the groups the user is a member of, directly or through a
// group nested under them.
type Subject struct {
	IDs           []string
	Email         string
	EmailVerified bool
	Groups        []string
}

// Allows reports whether a user matches.
func (a *Access) Allows(sub *Subject) bool {
	if a == nil || sub == nil {
		return false
	}
	if a.AnyUser {
		return true
	}
	for _, id := range sub.IDs {
		if id != "" && slices.Contains(a.Subjects, id) {
			return true
		}
	}
	for _, g := range a.Groups {
		if slices.Contains(sub.Groups, g) {
			return true
		}
	}
	if sub.Email == "" || !sub.EmailVerified {
		return false
	}
	email := strings.ToLower(sub.Email)
	if slices.Contains(a.Emails, email) {
		return true
	}
	if at := strings.LastIndexByte(email, '@'); at >= 0 && slices.Contains(a.Domains, email[at+1:]) {
		return true
	}
	return false
}

var userIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

func (a *Access) normalize() error {
	for _, sub := range a.Subjects {
		// A bare provider subject used to match at any provider; it no longer matches at
		// all, so refuse it rather than silently locking people out.
		if !strings.Contains(sub, ":") && (!userIDRe.MatchString(sub) || strings.Trim(sub, "0123456789") == "") {
			return fmt.Errorf("subjects: %q is neither a Gatehouse user ID nor <upstream id>:<sub>", sub)
		}
	}
	for i, e := range a.Emails {
		a.Emails[i] = strings.ToLower(strings.TrimSpace(e))
	}
	for i, d := range a.Domains {
		a.Domains[i] = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
	}
	for _, g := range a.Groups {
		if !GroupNameRe.MatchString(g) {
			return fmt.Errorf("groups: %q is not a group name", g)
		}
	}
	return nil
}

// Client is a pre-registered OAuth/OIDC client (a web app, a CLI, a service).
type Client struct {
	ID   string `yaml:"client_id" json:"client_id,omitempty"`
	Name string `yaml:"name" json:"name,omitempty"`
	// RequireACR is the acr level every sign-in to the client must reach (acr.levels).
	RequireACR             string   `yaml:"require_acr" json:"require_acr,omitempty"`
	SecretHash             string   `yaml:"secret_hash" json:"-"` // "sha256:<hex>", from `gatehouse secret`
	SecretFile             string   `yaml:"secret_file" json:"-"` // or the plaintext secret, in a file
	RedirectURIs           []string `yaml:"redirect_uris" json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris" json:"post_logout_redirect_uris,omitempty"`
	// Scopes the client may request, besides the standard OIDC ones. Defaults to
	// openid profile email roles offline_access.
	Scopes []string `yaml:"scopes" json:"scopes,omitempty"`
	// Resources (RFC 8707) the client may request tokens for. Empty: any configured resource.
	Resources []string `yaml:"resources" json:"resources,omitempty"`
	Access    *Access  `yaml:"access" json:"access,omitempty"`
	// FirstParty clients skip the consent page (and, with the device grant, the device
	// approval page once the user has entered the code).
	FirstParty bool   `yaml:"first_party" json:"first_party,omitempty"`
	Theme      string `yaml:"theme" json:"theme,omitempty"`
	// SigningAlg signs this client's ID tokens (and its access tokens when no resource is
	// requested). Default: signing.default.
	SigningAlg string `yaml:"signing_alg" json:"signing_alg,omitempty"`
	// GrantTypes the client may use: authorization_code, refresh_token,
	// client_credentials, urn:ietf:params:oauth:grant-type:token-exchange and
	// urn:ietf:params:oauth:grant-type:device_code. Default: authorization_code and
	// refresh_token.
	GrantTypes []string `yaml:"grant_types" json:"grant_types,omitempty"`
	// TokenExchange is the client's token exchange policy (RFC 8693).
	TokenExchange *TokenExchange `yaml:"token_exchange" json:"token_exchange,omitempty"`
	// TokenEndpointAuthMethod is how the client authenticates: none, client_secret_basic,
	// client_secret_post, private_key_jwt, tls_client_auth or self_signed_tls_client_auth.
	// Default: from what is set (a secret allows client_secret_basic and _post).
	TokenEndpointAuthMethod string `yaml:"token_endpoint_auth_method" json:"token_endpoint_auth_method,omitempty"`
	// JWKS (inline) or JWKSURI hold the client's public keys, for private_key_jwt and
	// self_signed_tls_client_auth.
	JWKS    any    `yaml:"jwks" json:"jwks,omitempty"`
	JWKSURI string `yaml:"jwks_uri" json:"jwks_uri,omitempty"`
	// The certificate identity of a tls_client_auth client (RFC 8705 §2.1.2): exactly one.
	TLSClientAuthSubjectDN string `yaml:"tls_client_auth_subject_dn" json:"tls_client_auth_subject_dn,omitempty"`
	TLSClientAuthSANDNS    string `yaml:"tls_client_auth_san_dns" json:"tls_client_auth_san_dns,omitempty"`
	TLSClientAuthSANURI    string `yaml:"tls_client_auth_san_uri" json:"tls_client_auth_san_uri,omitempty"`
	TLSClientAuthSANIP     string `yaml:"tls_client_auth_san_ip" json:"tls_client_auth_san_ip,omitempty"`
	TLSClientAuthSANEmail  string `yaml:"tls_client_auth_san_email" json:"tls_client_auth_san_email,omitempty"`
	// CertificateBoundTokens binds the client's access tokens to its TLS certificate
	// (RFC 8705 §3, cnf x5t#S256).
	CertificateBoundTokens bool `yaml:"tls_client_certificate_bound_access_tokens" json:"tls_client_certificate_bound_access_tokens,omitempty"`
	// RequirePAR accepts the client's authorization requests only through the pushed
	// authorization request endpoint (RFC 9126).
	RequirePAR bool `yaml:"require_pushed_authorization_requests" json:"require_pushed_authorization_requests,omitempty"`
	// RequireSignedRequestObject accepts the client's authorization requests only as a
	// signed request object (RFC 9101). Needs jwks or jwks_uri.
	RequireSignedRequestObject bool `yaml:"require_signed_request_object" json:"require_signed_request_object,omitempty"`
	// DPoPBoundAccessTokens requires a DPoP proof (RFC 9449) on every token request, so
	// all its access tokens are bound to the client's DPoP key.
	DPoPBoundAccessTokens bool `yaml:"dpop_bound_access_tokens" json:"dpop_bound_access_tokens,omitempty"`
	// BackchannelLogoutURI is sent a logout token (OpenID Connect Back-Channel Logout 1.0)
	// when a session that signed a user in to the client ends. https, or http on loopback.
	BackchannelLogoutURI string `yaml:"backchannel_logout_uri" json:"backchannel_logout_uri,omitempty"`
	// BackchannelLogoutSessionRequired: the client needs a sid in every logout token, so it
	// isn't sent the logouts of a whole user (account disabled or deleted, app disconnected)
	// that name no session.
	BackchannelLogoutSessionRequired bool `yaml:"backchannel_logout_session_required" json:"backchannel_logout_session_required,omitempty"`
	// BackchannelTokenDeliveryMode is how a CIBA client (grant
	// urn:openid:params:grant-type:ciba) learns the user decided: poll (the default) or ping.
	BackchannelTokenDeliveryMode string `yaml:"backchannel_token_delivery_mode" json:"backchannel_token_delivery_mode,omitempty"`
	// BackchannelClientNotificationEndpoint is where a ping mode client is notified.
	BackchannelClientNotificationEndpoint string `yaml:"backchannel_client_notification_endpoint" json:"backchannel_client_notification_endpoint,omitempty"`
	// CIBARequireRecentLogin: the user approves the client's CIBA requests only within
	// account.reauth_window of signing in, so an unattended signed-in browser can't.
	CIBARequireRecentLogin bool `yaml:"ciba_require_recent_login" json:"ciba_require_recent_login,omitempty"`
	// CIBARequireMFA: the user approves the client's CIBA requests only from a sign-in with
	// a second factor (or a passkey).
	CIBARequireMFA bool `yaml:"ciba_require_mfa" json:"ciba_require_mfa,omitempty"`
	// Roles are the client's own roles: they go in its tokens' resource_access claim, under
	// its client_id (with the roles scope).
	Roles RoleSet `yaml:"roles" json:"roles,omitempty"`
	// GroupsClaim lets the client ask for the groups scope, which puts the user's groups in
	// its tokens: "names" (every group, inherited ones too) or "paths" (/parent/child).
	GroupsClaim string `yaml:"groups_claim" json:"groups_claim,omitempty"`
	// Claims add claims to the client's tokens (see ClaimMapper).
	Claims []*ClaimMapper `yaml:"claims" json:"claims,omitempty"`
	// Organization is "required" (every sign-in is for one of the user's organizations) or
	// "optional" (for one when the request names it, or with the organization scope).
	Organization string `yaml:"organization" json:"organization,omitempty"`

	secretDigest []byte
	authMethod   string
	jwks         *jose.JSONWebKeySet
}

// Resource is a protected API. Its URL becomes the access token's aud.
type Resource struct {
	URL    string   `yaml:"url" json:"url,omitempty"`
	Name   string   `yaml:"name" json:"name,omitempty"`
	Scopes []string `yaml:"scopes" json:"scopes,omitempty"`
	Access *Access  `yaml:"access" json:"access,omitempty"`
	Theme  string   `yaml:"theme" json:"theme,omitempty"`
	// RequireACR is the acr level a sign-in must reach for tokens for this resource.
	RequireACR string `yaml:"require_acr" json:"require_acr,omitempty"`
	// SigningAlg signs access tokens for this resource. Default: signing.default.
	SigningAlg string `yaml:"signing_alg" json:"signing_alg,omitempty"`
	// Introspection lets the resource server call the introspection endpoint (RFC 7662).
	Introspection *Credentials `yaml:"introspection" json:"introspection,omitempty"`
	// Roles are the resource's own roles: they go in its access tokens' resource_access
	// claim, under its URL (with the roles scope).
	Roles RoleSet `yaml:"roles" json:"roles,omitempty"`
	// Claims add claims to the resource's access tokens (see ClaimMapper).
	Claims []*ClaimMapper `yaml:"claims" json:"claims,omitempty"`
}

func (r *Resource) DisplayName() string {
	if r.Name != "" {
		return r.Name
	}
	return r.URL
}

type CIMD struct {
	Enabled               *bool    `yaml:"enabled"`
	AllowedHosts          []string `yaml:"allowed_hosts"`
	RedirectHosts         []string `yaml:"redirect_hosts"`
	AllowLoopbackRedirect *bool    `yaml:"allow_loopback_redirects"`
	ConsentSkipHosts      []string `yaml:"consent_skip_hosts"`
	MaxBytes              int64    `yaml:"max_bytes"`
	Timeout               Duration `yaml:"timeout"`
	CacheMin              Duration `yaml:"cache_min"`
	CacheMax              Duration `yaml:"cache_max"`
	NegativeCache         Duration `yaml:"negative_cache"`
	Theme                 string   `yaml:"theme"`
}

type DCR struct {
	Enabled               bool     `yaml:"enabled"`
	RedirectHosts         []string `yaml:"redirect_hosts"`
	AllowLoopbackRedirect *bool    `yaml:"allow_loopback_redirects"`
	MaxClients            int      `yaml:"max_clients"`
}

type Tokens struct {
	AccessTTL       Duration `yaml:"access_ttl"`
	IDTokenTTL      Duration `yaml:"id_token_ttl"`
	RefreshSliding  Duration `yaml:"refresh_sliding_ttl"`
	RefreshAbsolute Duration `yaml:"refresh_absolute_ttl"`
	CodeTTL         Duration `yaml:"code_ttl"`
	// DeviceCodeTTL is how long a device authorization (RFC 8628) waits for the user.
	DeviceCodeTTL Duration `yaml:"device_code_ttl"`
	// CIBARequestTTL is how long a CIBA request waits for the user (and the most a client's
	// requested_expiry may ask for).
	CIBARequestTTL Duration `yaml:"ciba_request_ttl"`
	InteractionTTL Duration `yaml:"interaction_ttl"`
	SessionIdle    Duration `yaml:"session_idle_ttl"`
	SessionMax     Duration `yaml:"session_max_ttl"`
}

// PAR is pushed authorization requests (RFC 9126).
type PAR struct {
	// Required accepts authorization requests only through the PAR endpoint, for every
	// client of the realm.
	Required bool `yaml:"required"`
	// RequestURITTL is how long a pushed request's request_uri works. Default 60s.
	RequestURITTL Duration `yaml:"request_uri_ttl"`
}

// DPoP is proof of possession for tokens (RFC 9449).
type DPoP struct {
	// RequireNonce makes clients include a nonce Gatehouse handed out (DPoP-Nonce) in
	// every proof, so a proof can't be made ahead of time.
	RequireNonce bool `yaml:"require_nonce"`
	// NonceTTL is how long a nonce is accepted. Default 5m.
	NonceTTL Duration `yaml:"nonce_ttl"`
	// ProofMaxAge is how old a proof's iat may be. Default 5m.
	ProofMaxAge Duration `yaml:"proof_max_age"`
}

type UI struct {
	// Dir serves your own build of the UI instead of the embedded one.
	Dir string `yaml:"dir"`
	// ThemesDir holds theme folders (<name>/theme.json, logo, extra CSS).
	ThemesDir string `yaml:"themes_dir"`
	// Theme is the default theme name.
	Theme string `yaml:"theme"`
}

type RateLimits struct {
	Authorize int `yaml:"authorize"`
	Token     int `yaml:"token"`
	API       int `yaml:"api"`
	Register  int `yaml:"register"`
	// Login covers password, second-factor, sign-up and email-link calls. Default 20.
	Login int `yaml:"login"`
	// SCIM covers the provisioning API (per address, like the rest). Default 600.
	SCIM int `yaml:"scim"`
}

type Admin struct {
	TokenHash string `yaml:"token_hash"`
	TokenFile string `yaml:"token_file"`
	// RuntimeConfig lets clients, resources and realm roles be defined in the database
	// through the admin API and the CLI. Default true; false keeps the config file the only
	// source (GitOps).
	RuntimeConfig *bool `yaml:"runtime_config"`
	// Console is the admin web console (<issuer>/admin/), for signed-in users.
	Console *Console `yaml:"console"`

	digest []byte
}

func (a *Admin) Enabled() bool { return a.digest != nil }

func (a *Admin) Check(token string) bool { return checkDigest(a.digest, token) }

func subtleEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// Local is password sign-in, accounts created in Gatehouse itself.
type Local struct {
	Enabled *bool `yaml:"enabled"` // default true
	// Signup: "invite" (only admins create accounts: CLI or admin API), "domains" (anyone
	// with a verified address at signup_domains; needs email), or "open".
	Signup        string   `yaml:"signup"`
	SignupDomains []string `yaml:"signup_domains"`
	// RequireVerifiedEmail refuses password sign-in until the address is verified.
	// Default: true when email is configured.
	RequireVerifiedEmail *bool    `yaml:"require_verified_email"`
	PasswordMinLength    int      `yaml:"password_min_length"` // default 10
	MaxFailedLogins      int      `yaml:"max_failed_logins"`   // default 5
	Lockout              Duration `yaml:"lockout"`             // default 15m
	// NotifyUser emails the owner when guessing trips the account's throttle: password
	// sign-in from new networks is paused, or a day's wrong passwords reach the alert
	// level. Default true. (A wrong second-factor code always emails: whoever enters one
	// has the password.)
	NotifyUser *bool `yaml:"notify_user"`
	// LinkTTL is how long email links (verify, reset, invite) work. Default 24h; invites 7d.
	LinkTTL Duration `yaml:"link_ttl"`
	// ResetTTL is how long a forgot-password link works. Default 1h.
	ResetTTL  Duration `yaml:"reset_ttl"`
	InviteTTL Duration `yaml:"invite_ttl"`
	// EmailCode and MagicLink are passwordless sign-in by email (signin.go).
	EmailCode EmailCode `yaml:"email_code"`
	MagicLink MagicLink `yaml:"magic_link"`
}

// Notify says whether the owner is emailed when guessing trips the account's throttle.
func (l *Local) Notify() bool { return l.NotifyUser == nil || *l.NotifyUser }

// Passkeys are WebAuthn credentials: a sign-in method on their own and a second factor.
type Passkeys struct {
	Enabled *bool  `yaml:"enabled"` // default true
	RPID    string `yaml:"rp_id"`   // default: the issuer's host
	RPName  string `yaml:"rp_name"` // default "Gatehouse"
}

// Account is what users may change themselves.
type Account struct {
	AllowDelete *bool `yaml:"allow_delete"` // default true
	AllowLink   *bool `yaml:"allow_link"`   // default true: link providers to an account
	// ReauthWindow: sensitive changes need a sign-in this recent. Default 10m.
	ReauthWindow Duration `yaml:"reauth_window"`
}

// SMTP sends verification, reset and invite emails. Without it, admins hand out links.
type SMTP struct {
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"` // default 587
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
	From         string `yaml:"from"`
	// TLS: "starttls" (default), "tls" (implicit, port 465) or "none" (local relay only).
	TLS string `yaml:"tls"`
}

func (s *SMTP) Enabled() bool { return s.Host != "" }

// SendGrid sends the account emails through Twilio SendGrid's Mail Send API instead of
// SMTP. (SendGrid's SMTP relay works with smtp: too: host smtp.sendgrid.net, username
// apikey, the API key as the password.)
type SendGrid struct {
	// APIKey (or APIKeyFile) is a key with the Mail Send permission.
	APIKey     string `yaml:"api_key"`
	APIKeyFile string `yaml:"api_key_file"`
	// From is the sender, a verified sender or an address on an authenticated domain.
	From string `yaml:"from"`
	// Region is "global" (default: api.sendgrid.com) or "eu" (api.eu.sendgrid.com, for
	// an EU-pinned subuser).
	Region string `yaml:"region"`
	// Timeout bounds one call to the API. Default 10s, at most 1m.
	Timeout Duration `yaml:"timeout"`
}

func (s *SendGrid) Enabled() bool { return s.APIKey != "" || s.APIKeyFile != "" }

// TwilioEmail sends the account emails through the Twilio Email API
// (https://comms.twilio.com/v1/Emails) instead of SMTP.
type TwilioEmail struct {
	// APIKeySID and APIKeySecret (or APIKeySecretFile) sign each request (HTTP Basic). An
	// API key (SK...) and its secret, or the account SID (AC...) and its auth token.
	APIKeySID        string `yaml:"api_key_sid"`
	APIKeySecret     string `yaml:"api_key_secret"`
	APIKeySecretFile string `yaml:"api_key_secret_file"`
	// From is the sender, with a display name, on a domain verified in the Twilio Console.
	From string `yaml:"from"`
	// Timeout bounds one call to the API. Default 10s, at most 1m.
	Timeout Duration `yaml:"timeout"`
}

func (t *TwilioEmail) Enabled() bool { return t.APIKeySID != "" }

// MailEnabled reports whether Gatehouse can send email (smtp, sendgrid or twilio_email).
func (c *Config) MailEnabled() bool {
	return c.SMTP.Enabled() || c.SendGrid.Enabled() || c.TwilioEmail.Enabled()
}

// Redis is optional state shared by several instances: the request rate limits, the hourly
// email allowances and the once-per-period security notices, which are otherwise counted in
// each instance's memory. If Redis can't be reached, each instance counts on its own until
// it can.
type Redis struct {
	// URL is redis://[user[:password]@]host[:port][/db], or rediss:// for TLS.
	URL          string `yaml:"url"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
	// KeyPrefix starts every key Gatehouse writes. Default "gatehouse:".
	KeyPrefix string `yaml:"key_prefix"`
}

func (r *Redis) Enabled() bool { return r.URL != "" }

type Config struct {
	Issuer         string        `yaml:"issuer"`
	Listen         string        `yaml:"listen"`
	DataDir        string        `yaml:"data_dir"`
	Database       string        `yaml:"database"`
	Signing        Signing       `yaml:"signing"`
	TrustedProxies []string      `yaml:"trusted_proxies"`
	Upstreams      []*Upstream   `yaml:"upstreams"`
	Clients        []*Client     `yaml:"clients"`
	Resources      []*Resource   `yaml:"resources"`
	Roles          RoleSet       `yaml:"roles"`
	Groups         []*Group      `yaml:"groups"`
	Attributes     []*Attribute  `yaml:"attributes"`
	Organizations  Organizations `yaml:"organizations"`
	CIMD           CIMD          `yaml:"cimd"`
	DCR            DCR           `yaml:"dcr"`
	Tokens         Tokens        `yaml:"tokens"`
	UI             UI            `yaml:"ui"`
	RateLimits     RateLimits    `yaml:"rate_limits"`
	Admin          Admin         `yaml:"admin"`
	Local          Local         `yaml:"local"`
	Passkeys       Passkeys      `yaml:"passkeys"`
	Account        Account       `yaml:"account"`
	SMTP           SMTP          `yaml:"smtp"`
	SendGrid       SendGrid      `yaml:"sendgrid"`
	TwilioEmail    TwilioEmail   `yaml:"twilio_email"`
	MTLS           MTLS          `yaml:"mtls"`
	Redis          Redis         `yaml:"redis"`
	PAR            PAR           `yaml:"par"`
	DPoP           DPoP          `yaml:"dpop"`
	Passwords      Passwords     `yaml:"passwords"`
	Lockout        Lockout       `yaml:"lockout"`
	Captcha        Captcha       `yaml:"captcha"`
	SMS            SMS           `yaml:"sms"`
	MFA            MFA           `yaml:"mfa"`
	ACR            ACR           `yaml:"acr"`
	Terms          Terms         `yaml:"terms"`
	I18n           I18n          `yaml:"i18n"`
	Webhooks       []*Webhook    `yaml:"webhooks"`
	Metrics        Metrics       `yaml:"metrics"`
	Telemetry      Telemetry     `yaml:"telemetry"`
	// LDAP are directories people sign in to with the password form (directory.go).
	LDAP []*LDAP `yaml:"ldap"`
	// SCIM is the provisioning service at /scim/v2 (directory.go).
	SCIM SCIM `yaml:"scim"`
	// SAML is SAML 2.0 identity provider support (saml.go), for the service providers in
	// SAMLServiceProviders.
	SAML                 SAML                   `yaml:"saml"`
	SAMLServiceProviders []*SAMLServiceProvider `yaml:"saml_service_providers"`
	// SecretKeyFile holds the key that encrypts TOTP secrets; generated if missing.
	SecretKeyFile string `yaml:"secret_key_file"`

	realmID       string
	realms        []*Config
	serverAdmin   *Admin
	issuerPath    string
	clients       map[string]*Client
	resources     map[string]*Resource
	upstreams     map[string]*Upstream
	introspectors map[string]string // introspection client_id -> resource URL
	groups        map[string]*Group
	samlSPs       map[string]*SAMLServiceProvider
	// keptUpstreamClaims are the upstream claims claim mappers use.
	keptUpstreamClaims []string
	trustedProxies     []*net.IPNet
	// runtime names the entities of a snapshot made by WithRuntime.
	runtime runtimeNames
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// ExpandEnv is s with its ${NAME} references replaced as loading the file replaces them
// (an unset variable: empty).
func ExpandEnv(s string) string {
	return envRef.ReplaceAllStringFunc(s, func(m string) string { return os.Getenv(envRef.FindStringSubmatch(m)[1]) })
}

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw, filepath.Dir(path))
}

// Parse parses YAML configuration. Relative file paths are resolved against baseDir.
func Parse(raw []byte, baseDir string) (*Config, error) {
	var missing []string
	expanded := envRef.ReplaceAllStringFunc(string(raw), func(m string) string {
		name := envRef.FindStringSubmatch(m)[1]
		v, ok := os.LookupEnv(name)
		if !ok {
			missing = append(missing, name)
		}
		return v
	})
	if len(missing) > 0 {
		return nil, fmt.Errorf("config references unset environment variables: %s", strings.Join(missing, ", "))
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(expanded), &doc); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
		root := doc.Content[0]
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "realms" {
				realms := resolve(root.Content[i+1])
				if err := checkRealmsFields(root, realms); err != nil {
					return nil, fmt.Errorf("config: %w", err)
				}
				c, err := parseRealms(root, realms, baseDir)
				if err != nil {
					return nil, fmt.Errorf("config: %w", err)
				}
				return c, nil
			}
		}
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(expanded))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.realmID = DefaultRealm
	if err := c.finish(baseDir); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func readSecretFile(baseDir, path string) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func parseDigest(h string) ([]byte, error) {
	hexDigest, ok := strings.CutPrefix(h, "sha256:")
	if !ok {
		return nil, errors.New(`secret hashes look like "sha256:<hex>" (see: gatehouse secret)`)
	}
	d, err := hex.DecodeString(hexDigest)
	if err != nil || len(d) != sha256.Size {
		return nil, errors.New("invalid sha256 secret hash")
	}
	return d, nil
}

// HashSecret returns the "sha256:<hex>" form used in the config.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func def[T comparable](v *T, d T) {
	var zero T
	if *v == zero {
		*v = d
	}
}

func boolDefault(p **bool, d bool) {
	if *p == nil {
		*p = &d
	}
}

func lowerAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// issuerChars are the characters an issuer may use. Links built from it go into emails, where
// HTML percent-encodes anything else in an href but not in the visible text, so the two would
// differ and mail clients flag a link whose text doesn't match where it goes.
var issuerChars = regexp.MustCompile(`^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9.\-_~/%]*)?$`)

func (c *Config) finish(baseDir string) error {
	iss, err := CanonicalURL(c.Issuer)
	if err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	if err := requireHTTPS(iss); err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	if !issuerChars.MatchString(iss) {
		return errors.New("issuer: use ASCII letters, digits and - . _ ~ / % only (write an internationalised host name in punycode, xn--...)")
	}
	c.Issuer = iss
	u, _ := url.Parse(iss)
	c.issuerPath = u.Path

	def(&c.Listen, ":8080")
	def(&c.DataDir, os.Getenv("GATEHOUSE_DATA_DIR")) // the Docker image sets /data
	def(&c.DataDir, "data")
	if !filepath.IsAbs(c.DataDir) {
		c.DataDir = filepath.Join(baseDir, c.DataDir)
	}
	// database is a SQLite file (relative to the config file, like every path) or a
	// PostgreSQL URL (postgres://user:pass@host/db?sslmode=verify-full).
	def(&c.Database, filepath.Join(c.DataDir, "gatehouse.db"))
	if strings.Contains(c.Database, "://") && !isDatabaseURL(c.Database) {
		return fmt.Errorf("database: %q is neither a file path nor a postgres:// URL", redactURL(c.Database))
	}
	if isDatabaseURL(c.Database) {
		if err := checkDatabaseURL(c.Database); err != nil {
			return fmt.Errorf("database: %w", err)
		}
	} else if keywordDSN.MatchString(c.Database) {
		// Would otherwise become a SQLite file named after the settings, password included.
		return errors.New("database: looks like PostgreSQL connection settings (key=value pairs); write them as a postgres:// URL")
	}
	if !isDatabaseURL(c.Database) && c.Database != ":memory:" && !filepath.IsAbs(c.Database) {
		c.Database = filepath.Join(baseDir, c.Database)
	}
	def(&c.Tokens.AccessTTL, Duration(10*time.Minute))
	def(&c.Tokens.IDTokenTTL, Duration(10*time.Minute))
	def(&c.Tokens.RefreshSliding, Duration(14*24*time.Hour))
	def(&c.Tokens.RefreshAbsolute, Duration(90*24*time.Hour))
	def(&c.Tokens.CodeTTL, Duration(2*time.Minute))
	def(&c.Tokens.DeviceCodeTTL, Duration(10*time.Minute))
	def(&c.Tokens.CIBARequestTTL, Duration(5*time.Minute))
	def(&c.Tokens.InteractionTTL, Duration(15*time.Minute))
	def(&c.Tokens.SessionIdle, Duration(24*time.Hour))
	def(&c.Tokens.SessionMax, Duration(14*24*time.Hour))
	def(&c.PAR.RequestURITTL, Duration(60*time.Second))
	if c.PAR.RequestURITTL.D() < 5*time.Second || c.PAR.RequestURITTL.D() > 10*time.Minute {
		return errors.New("par.request_uri_ttl must be between 5s and 10m")
	}
	def(&c.DPoP.NonceTTL, Duration(5*time.Minute))
	def(&c.DPoP.ProofMaxAge, Duration(5*time.Minute))
	if c.DPoP.ProofMaxAge.D() < 10*time.Second || c.DPoP.ProofMaxAge.D() > time.Hour {
		return errors.New("dpop.proof_max_age must be between 10s and 1h")
	}
	if c.DPoP.NonceTTL.D() < 10*time.Second || c.DPoP.NonceTTL.D() > time.Hour {
		return errors.New("dpop.nonce_ttl must be between 10s and 1h")
	}
	if c.Tokens.RefreshSliding > c.Tokens.RefreshAbsolute {
		return errors.New("tokens.refresh_sliding_ttl must not exceed refresh_absolute_ttl")
	}

	// Client ID metadata documents are fetched only from hosts the operator lists, so the
	// feature is on exactly when allowed_hosts names one (unless enabled says otherwise).
	boolDefault(&c.CIMD.Enabled, len(c.CIMD.AllowedHosts) > 0)
	boolDefault(&c.CIMD.AllowLoopbackRedirect, true)
	if *c.CIMD.Enabled && len(c.CIMD.AllowedHosts) == 0 {
		return errors.New("cimd.enabled needs cimd.allowed_hosts: the hosts whose metadata documents may be fetched")
	}
	c.CIMD.AllowedHosts = lowerAll(c.CIMD.AllowedHosts)
	c.CIMD.RedirectHosts = lowerAll(c.CIMD.RedirectHosts)
	c.CIMD.ConsentSkipHosts = lowerAll(c.CIMD.ConsentSkipHosts)
	def(&c.CIMD.MaxBytes, 16*1024)
	def(&c.CIMD.Timeout, Duration(5*time.Second))
	def(&c.CIMD.CacheMin, Duration(5*time.Minute))
	def(&c.CIMD.CacheMax, Duration(24*time.Hour))
	def(&c.CIMD.NegativeCache, Duration(time.Minute))

	boolDefault(&c.DCR.AllowLoopbackRedirect, true)
	c.DCR.RedirectHosts = lowerAll(c.DCR.RedirectHosts)
	def(&c.DCR.MaxClients, 50)

	def(&c.UI.Theme, "default")
	if c.UI.ThemesDir != "" && !filepath.IsAbs(c.UI.ThemesDir) {
		c.UI.ThemesDir = filepath.Join(baseDir, c.UI.ThemesDir)
	}
	if c.UI.Dir != "" && !filepath.IsAbs(c.UI.Dir) {
		c.UI.Dir = filepath.Join(baseDir, c.UI.Dir)
	}
	def(&c.RateLimits.Authorize, 60)
	def(&c.RateLimits.Token, 120)
	def(&c.RateLimits.API, 120)
	def(&c.RateLimits.Register, 10)
	def(&c.RateLimits.Login, 20)
	def(&c.RateLimits.SCIM, 600)

	if err := c.finishSigning(baseDir); err != nil {
		return err
	}
	if c.SecretKeyFile != "" && !filepath.IsAbs(c.SecretKeyFile) {
		c.SecretKeyFile = filepath.Join(baseDir, c.SecretKeyFile)
	}
	def(&c.SecretKeyFile, filepath.Join(c.DataDir, "secret.key"))
	if err := c.finishAccounts(baseDir); err != nil {
		return err
	}
	if err := c.finishPasswords(); err != nil {
		return err
	}
	if err := c.finishEmailSignIn(); err != nil {
		return err
	}
	if err := c.finishCaptcha(baseDir); err != nil {
		return err
	}
	if err := c.finishSMS(baseDir); err != nil {
		return err
	}
	if err := c.finishPolicy(); err != nil {
		return err
	}
	if err := c.finishSMS(baseDir); err != nil {
		return err
	}
	if err := c.finishTextNotices(); err != nil {
		return err
	}
	if err := c.finishI18n(); err != nil {
		return err
	}
	if err := c.finishRedis(baseDir); err != nil {
		return err
	}
	if err := c.finishWebhooks(baseDir); err != nil {
		return err
	}
	if err := c.finishMetrics(); err != nil {
		return err
	}
	if err := c.finishTelemetry(baseDir); err != nil {
		return err
	}

	for _, cidr := range c.TrustedProxies {
		if !strings.Contains(cidr, "/") {
			if strings.Contains(cidr, ":") {
				cidr += "/128"
			} else {
				cidr += "/32"
			}
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("trusted_proxies: %w", err)
		}
		c.trustedProxies = append(c.trustedProxies, n)
	}

	if err := c.MTLS.finish(baseDir, len(c.trustedProxies)); err != nil {
		return err
	}

	if len(c.Upstreams) == 0 && !c.LocalEnabled() && !c.PasskeysEnabled() && len(c.LDAP) == 0 {
		return errors.New("configure an upstream identity provider or a directory (ldap), or enable local (password) accounts")
	}
	c.upstreams = map[string]*Upstream{}
	for _, up := range c.Upstreams {
		if err := finishUpstream(up, baseDir); err != nil {
			return err
		}
		if _, dup := c.upstreams[up.ID]; dup {
			return fmt.Errorf("duplicate upstream %q", up.ID)
		}
		c.upstreams[up.ID] = up
	}

	c.resources = map[string]*Resource{}
	for _, r := range c.Resources {
		if err := c.finishResource(r); err != nil {
			return err
		}
		if _, dup := c.resources[r.URL]; dup {
			return fmt.Errorf("duplicate resource %s", r.URL)
		}
		c.resources[r.URL] = r
	}

	c.clients = map[string]*Client{}
	for _, cl := range c.Clients {
		if cl.ID != "" {
			if _, dup := c.clients[cl.ID]; dup {
				return fmt.Errorf("duplicate client %q", cl.ID)
			}
		}
		if err := c.finishClient(cl, baseDir); err != nil {
			return err
		}
		c.clients[cl.ID] = cl
	}
	for _, cl := range c.Clients {
		if err := c.finishTokenExchange(cl); err != nil {
			return fmt.Errorf("client %s: %w", cl.ID, err)
		}
	}
	if err := c.finishIntrospection(baseDir); err != nil {
		return err
	}

	if err := c.finishAuthz(); err != nil {
		return err
	}
	if err := c.finishACR(); err != nil {
		return err
	}
	if err := c.finishLDAP(baseDir); err != nil {
		return err
	}
	if err := c.finishSCIM(baseDir); err != nil {
		return err
	}
	if err := c.finishSAML(baseDir); err != nil {
		return err
	}

	if err := c.Admin.finish(baseDir); err != nil {
		return fmt.Errorf("admin: %w", err)
	}
	return nil
}

// finishResource checks and normalizes one resource (from the config, or defined at run
// time through the admin API): its URL and access rule. Its roles and claims are checked
// by finishResourceAuthz, once attributes and upstreams are known.
func (c *Config) finishResource(r *Resource) error {
	if r == nil {
		return errors.New("a resource is empty")
	}
	u, err := CanonicalURL(r.URL)
	if err != nil {
		return fmt.Errorf("resource %q: %w", r.URL, err)
	}
	if err := requireHTTPS(u); err != nil {
		return fmt.Errorf("resource %q: %w", r.URL, err)
	}
	r.URL = u
	if r.Access.empty() {
		return fmt.Errorf("resource %s: set access (emails, subjects, domains or any_user: true)", u)
	}
	if err := r.Access.normalize(); err != nil {
		return fmt.Errorf("resource %s: %w", u, err)
	}
	return nil
}

// finishClient checks and normalizes one client (from the config, or defined at run time
// through the admin API) against the resources already known. Its token exchange policy,
// roles and claims are checked afterwards (finishTokenExchange, finishClientAuthz).
func (c *Config) finishClient(cl *Client, baseDir string) error {
	if cl == nil || cl.ID == "" {
		return errors.New("each client needs a client_id")
	}
	if strings.Contains(cl.ID, "://") {
		return fmt.Errorf("client %q: URL client IDs are reserved for client metadata documents", cl.ID)
	}
	d, err := readDigest(baseDir, cl.SecretHash, cl.SecretFile)
	if err != nil {
		return fmt.Errorf("client %s: %w", cl.ID, err)
	}
	cl.secretDigest = d
	for i, res := range cl.Resources {
		u, err := CanonicalURL(res)
		if err != nil || c.resources[u] == nil {
			return fmt.Errorf("client %s: resource %q is not configured", cl.ID, res)
		}
		cl.Resources[i] = u
	}
	if err := c.finishClientAuth(cl); err != nil {
		return fmt.Errorf("client %s: %w", cl.ID, err)
	}
	// Redirect URIs and an access rule are for clients that sign people in (a device
	// signs them in elsewhere, so needs no redirect URI).
	if cl.AllowsGrant(GrantAuthCode) || cl.AllowsGrant(GrantDeviceCode) || cl.AllowsGrant(GrantCIBA) {
		if len(cl.RedirectURIs) == 0 && cl.AllowsGrant(GrantAuthCode) {
			return fmt.Errorf("client %s: redirect_uris is required", cl.ID)
		}
		if cl.Access == nil {
			return fmt.Errorf("client %s: set access (emails, subjects, domains or any_user: true)", cl.ID)
		}
	}
	if !cl.AllowsGrant(GrantAuthCode) && (len(cl.RedirectURIs) > 0 || len(cl.PostLogoutRedirectURIs) > 0) {
		return fmt.Errorf("client %s: redirect URIs are for clients with the authorization_code grant", cl.ID)
	}
	// first_party skips the consent page, and for the device grant the approval page.
	if cl.FirstParty && !cl.AllowsGrant(GrantAuthCode) && !cl.AllowsGrant(GrantDeviceCode) {
		return fmt.Errorf("client %s: first_party is for clients with the authorization_code or device grant", cl.ID)
	}
	for _, ru := range append(slices.Clone(cl.RedirectURIs), cl.PostLogoutRedirectURIs...) {
		if err := ValidateRedirectURI(ru); err != nil {
			return fmt.Errorf("client %s: %w", cl.ID, err)
		}
	}
	if cl.Access != nil {
		if cl.Access.empty() {
			return fmt.Errorf("client %s: access is empty", cl.ID)
		}
		if err := cl.Access.normalize(); err != nil {
			return fmt.Errorf("client %s: %w", cl.ID, err)
		}
	}
	def(&cl.Name, cl.ID)
	return nil
}

func (a *Admin) finish(baseDir string) error {
	if a.Console != nil {
		if err := a.Console.finish(); err != nil {
			return err
		}
	}
	switch {
	case a.TokenHash != "" && a.TokenFile != "":
		return errors.New("set token_hash or token_file, not both")
	case a.TokenHash != "":
		d, err := parseDigest(a.TokenHash)
		if err != nil {
			return err
		}
		a.digest = d
	case a.TokenFile != "":
		s, err := readSecretFile(baseDir, a.TokenFile)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(s))
		a.digest = sum[:]
	}
	return nil
}

func (c *Config) IssuerPath() string { return c.issuerPath }

// URL returns an absolute URL under the issuer.
func (c *Config) URL(path string) string { return c.Issuer + path }

func (c *Config) Client(id string) *Client { return c.clients[id] }

func (c *Config) Upstream(id string) *Upstream { return c.upstreams[id] }

// Resource looks a resource up by URL, tolerating case and a trailing slash.
func (c *Config) Resource(raw string) *Resource {
	if raw == "" {
		return nil
	}
	u, err := CanonicalURL(raw)
	if err != nil {
		return nil
	}
	return c.resources[u]
}

// TrustedProxy reports whether a peer address may set X-Forwarded-For.
func (c *Config) TrustedProxy(ip net.IP) bool {
	for _, n := range c.trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// RolesFor returns the realm roles a user has: by rule, by assignment, and included.
func (c *Config) RolesFor(sub *Subject, assigned []string) []string {
	return c.Roles.Granted(sub, assigned)
}

// AllScopes lists the scopes for discovery metadata.
func (c *Config) AllScopes() []string {
	seen := map[string]bool{}
	out := []string{"openid", "profile", "email", "roles", "offline_access"}
	for _, cl := range c.Clients {
		if cl.GroupsClaim != "" && !slices.Contains(out, "groups") {
			out = append(out, "groups")
		}
	}
	if c.Organizations.Enabled {
		out = append(out, "organization")
	}
	for _, s := range out {
		seen[s] = true
	}
	for _, r := range c.Resources {
		for _, s := range r.Scopes {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// CanonicalURL lowercases scheme and host and drops a trailing slash. It refuses
// relative URLs, userinfo, queries and fragments.
func CanonicalURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errors.New("must be an absolute http(s) URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("must not have userinfo, a query or a fragment")
	}
	host := strings.ToLower(u.Host)
	return strings.ToLower(u.Scheme) + "://" + host + strings.TrimRight(u.EscapedPath(), "/"), nil
}

func requireHTTPS(u string) error {
	p, _ := url.Parse(u)
	if p.Scheme == "https" || IsLoopbackHost(p.Hostname()) {
		return nil
	}
	return errors.New("must be https (http is allowed for localhost only)")
}

// IsLoopbackHost reports whether host is localhost or a loopback IP literal.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateNotificationURI checks a URL Gatehouse posts to (a back-channel logout URI, a
// CIBA client notification endpoint): absolute https, or http on loopback, without
// userinfo or a fragment.
func ValidateNotificationURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%q must be an absolute URL without userinfo or a fragment", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !IsLoopbackHost(u.Hostname())) {
		return fmt.Errorf("%q must be https (http is allowed for loopback addresses only)", raw)
	}
	return nil
}

// ValidateRedirectURI checks a registered redirect URI: absolute, no fragment, https or
// http on loopback, or a private-use scheme (com.example.app:/cb) for native apps.
func ValidateRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("redirect URI %q is not absolute", raw)
	}
	if u.Fragment != "" {
		return fmt.Errorf("redirect URI %q must not have a fragment", raw)
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("redirect URI %q has no host", raw)
		}
		if strings.ContainsAny(u.Host, "*") || u.User != nil {
			return fmt.Errorf("redirect URI %q: no wildcards or userinfo; redirect URIs match exactly", raw)
		}
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return fmt.Errorf("redirect URI %q: http is allowed for loopback addresses only", raw)
		}
	default:
		if !strings.Contains(u.Scheme, ".") {
			return fmt.Errorf("redirect URI %q: custom schemes must be reverse-domain (com.example.app)", raw)
		}
	}
	return nil
}

// isDatabaseURL reports a PostgreSQL connection URL (the store opens anything else as a
// SQLite file).
func isDatabaseURL(s string) bool {
	return strings.HasPrefix(s, "postgres://") || strings.HasPrefix(s, "postgresql://")
}

// keywordDSN matches a PostgreSQL keyword/value connection string: nothing but key=value
// pairs. (A SQLite file named like one, "user=alice.db", is refused too.)
var keywordDSN = regexp.MustCompile(`^\s*[A-Za-z_]+\s*=\s*('[^']*'|\S*)(\s+[A-Za-z_]+\s*=\s*('[^']*'|\S*))*\s*$`)

// checkDatabaseURL checks a PostgreSQL URL. Its messages never include the URL or any part
// of it, which may carry the password. The hosts and TLS settings are taken from the
// driver's own reading of the URL (pgconn.ParseConfig, which also reads PGHOST, PGSSLMODE
// and the like), so the check and the connection can't disagree. A server on another host
// must say how to use TLS: by default the driver tries TLS without checking the
// certificate and falls back to plain text.
func checkDatabaseURL(s string) error {
	const encode = "the PostgreSQL URL doesn't parse: percent-encode @ : / ? # % in the user name and password"
	// The user name and password end at the first @ for the driver, but at the last for
	// other parsers: refuse anything they could read differently.
	rest := s[strings.Index(s, "://")+3:]
	if k := strings.Index(rest, "/"); k >= 0 {
		rest = rest[:k]
	}
	if at := strings.LastIndex(rest, "@"); strings.Contains(s, "#") || at >= 0 && (strings.Count(rest, "@") > 1 || strings.Contains(rest[:at], "?")) {
		return errors.New(encode)
	}
	if _, err := url.Parse(s); err != nil {
		return errors.New(encode)
	}
	cfg, err := pgconn.ParseConfig(s)
	if err != nil {
		return errors.New(encode)
	}
	type target struct {
		host string
		tls  bool
	}
	targets := []target{{cfg.Host, cfg.TLSConfig != nil}}
	for _, f := range cfg.Fallbacks {
		targets = append(targets, target{f.Host, f.TLSConfig != nil})
	}
	withTLS, withoutTLS := map[string]bool{}, map[string]bool{}
	for _, t := range targets {
		if localDatabaseHost(t.host) {
			continue
		}
		if t.tls {
			withTLS[t.host] = true
		} else {
			withoutTLS[t.host] = true
		}
	}
	for h := range withTLS {
		if withoutTLS[h] {
			// sslmode prefer (the default) or allow: TLS if offered, otherwise plain text.
			return errors.New("the PostgreSQL URL names a server on another host but no sslmode: add sslmode=verify-full (or sslmode=disable for a server on a private network without TLS)")
		}
	}
	return nil
}

// localDatabaseHost reports a server on this machine: a socket directory, localhost or a
// loopback address.
func localDatabaseHost(h string) bool {
	if strings.HasPrefix(h, "/") || h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// redactURL drops the password from a URL, for messages.
func redactURL(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Redacted()
	}
	return "(unparseable)"
}

// DatabaseKind is "postgres" for a PostgreSQL URL and "sqlite" for a file.
func (c *Config) DatabaseKind() string {
	if isDatabaseURL(c.Database) {
		return "postgres"
	}
	return "sqlite"
}

// finishRedis checks the redis settings. Messages never include the URL, which may carry the
// password.
func (c *Config) finishRedis(baseDir string) error {
	r := &c.Redis
	if !r.Enabled() {
		if r.Password != "" || r.PasswordFile != "" || r.KeyPrefix != "" {
			return errors.New("redis: set url")
		}
		return nil
	}
	u, err := url.Parse(r.URL)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" || u.Fragment != "" {
		return errors.New("redis.url must be redis://host:port/db or rediss://host:port/db (percent-encode @ : / ? # % in the password)")
	}
	if db := strings.Trim(u.Path, "/"); db != "" {
		if n, err := strconv.Atoi(db); err != nil || n < 0 {
			return errors.New("redis.url: the path must be a database number")
		}
	}
	if _, has := u.User.Password(); has && (r.Password != "" || r.PasswordFile != "") {
		return errors.New("redis: the url has a password: don't also set password or password_file")
	}
	if r.Password != "" && r.PasswordFile != "" {
		return errors.New("redis: set password or password_file, not both")
	}
	if r.PasswordFile != "" {
		p, err := readSecretFile(baseDir, r.PasswordFile)
		if err != nil {
			return fmt.Errorf("redis.password_file: %w", err)
		}
		r.Password = p
	}
	def(&r.KeyPrefix, "gatehouse:")
	return nil
}
