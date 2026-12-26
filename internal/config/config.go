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
	// Email addresses: Users whose email address is one of these match, once the address is
	// verified. Case doesn't matter.
	Emails []string `yaml:"emails" json:"emails,omitempty" docs:"configuration.md#roles-and-access-rules"`
	// User IDs: Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user
	// has linked (`google:1098...`). A bare provider subject is refused.
	//
	// A bare subject used to match at any provider; normalize refuses it now.
	Subjects []string `yaml:"subjects" json:"subjects,omitempty" docs:"configuration.md#roles-and-access-rules"`
	// Email domains: Users with a verified email address at one of these domains match
	// (`example.com`). Subdomains don't match.
	Domains []string `yaml:"domains" json:"domains,omitempty" docs:"configuration.md#roles-and-access-rules"`
	// Groups: Members of these groups match, including members of their subgroups. A
	// group's own members rule can't name groups.
	Groups []string `yaml:"groups" json:"groups,omitempty" docs:"configuration.md#groups"`
	// Any user: Every user who can sign in matches. Not allowed in the admin console's
	// rules.
	AnyUser bool `yaml:"any_user" json:"any_user,omitempty" docs:"configuration.md#roles-and-access-rules"`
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
	// Client ID: The identifier the app sends as `client_id`. Unique in the realm, and not a
	// URL: URL client IDs are client metadata documents.
	ID string `yaml:"client_id" json:"client_id,omitempty" example:"notes" docs:"configuration.md#clients"`
	// Name: The app's name as people see it on the consent page and the account page. Empty
	// means the client ID.
	Name string `yaml:"name" json:"name,omitempty" example:"Notes" docs:"configuration.md#clients"`
	// Required ACR level: The level from `acr.levels` that every sign-in to this app must
	// reach. Users short of it are asked for a second factor. Empty requires none.
	RequireACR string `yaml:"require_acr" json:"require_acr,omitempty" needs:"acr" docs:"configuration.md#acr-levels-and-step-up"`
	// Secret hash: The client secret's hash, `sha256:<hex>`, from `gatehouse secret`. Set this
	// or the secret file for a confidential client; neither makes a public client.
	SecretHash string `yaml:"secret_hash" json:"-" file:"secret_file" docs:"configuration.md#clients"`
	// Secret file: A file holding the plaintext client secret, instead of the secret hash.
	// Relative paths are from the config file's folder.
	SecretFile string `yaml:"secret_file" json:"-" example:"secrets/notes-client" docs:"configuration.md#clients"`
	// Redirect URIs: Where the app may be sent back after sign-in, matched exactly. https,
	// http on a loopback address, or a reverse-domain scheme (`com.example.app:/cb`).
	// Required with the authorization_code grant.
	RedirectURIs []string `yaml:"redirect_uris" json:"redirect_uris,omitempty" docs:"configuration.md#clients"`
	// Post-logout redirect URIs: Where the app may send people after they sign out at
	// `/logout`, matched exactly. The same rules as redirect URIs.
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris" json:"post_logout_redirect_uris,omitempty" docs:"configuration.md#clients"`
	// Extra scopes: Scopes the app may request besides openid, profile, email, roles,
	// offline_access and the scopes of the resource it asks for.
	Scopes []string `yaml:"scopes" json:"scopes,omitempty" docs:"configuration.md#clients"`
	// Resources: The resource URLs the app may request tokens for (RFC 8707). Empty means any
	// configured resource; client_credentials clients must list theirs.
	Resources []string `yaml:"resources" json:"resources,omitempty" docs:"configuration.md#clients"`
	// Who may sign in: The access rule users must match to sign in to the app. Required for
	// apps that sign people in (authorization code, device and CIBA grants).
	Access *Access `yaml:"access" json:"access,omitempty" docs:"configuration.md#roles-and-access-rules"`
	// First party: Skips the consent page (and, with the device grant, the approval page
	// after the code is entered). Consent is still shown for loopback redirect URIs.
	FirstParty bool `yaml:"first_party" json:"first_party,omitempty" docs:"configuration.md#clients"`
	// In-app sign-in: Lets the app sign people in on its own screens, without a browser: it
	// collects their password and codes itself. Only for your own native apps; needs first
	// party.
	//
	// The authorization challenge endpoint (draft-ietf-oauth-first-party-apps), with PKCE and
	// DPoP always required. Separate from first_party, which only skips consent.
	InAppSignIn bool `yaml:"in_app_sign_in" json:"in_app_sign_in,omitempty" docs:"in-app-sign-in.md#turning-it-on"`
	// Passkey origins: Where the app's own passkey answers come from: `https://` and the
	// passkey RP ID for Apple platforms, `android:apk-key-hash:` and the signing certificate's
	// hash for Android. Empty means no passkeys in in-app sign-in.
	PasskeyOrigins []string `yaml:"passkey_origins" json:"passkey_origins,omitempty" advanced:"true" docs:"in-app-sign-in.md#passkeys"`
	// App attestation: Asks for proof from the phone's platform that in-app sign-in is used by
	// a genuine copy of the app, not by a script or a changed one.
	Attestation *Attestation `yaml:"attestation" json:"attestation,omitempty" docs:"in-app-sign-in.md#app-attestation"`
	// Theme: The theme for this app's sign-in pages, by name. Empty means the resource's
	// theme, then `ui.theme`.
	Theme string `yaml:"theme" json:"theme,omitempty" example:"notes" docs:"theming.md#choosing-a-theme"`
	// Signing algorithm: Signs this app's ID tokens, and its access tokens when no resource
	// is requested. Empty means `signing.default`.
	SigningAlg string `yaml:"signing_alg" json:"signing_alg,omitempty" example:"EdDSA" docs:"signing.md#choosing-per-client-or-resource"`
	// Grant types: The grants the app may use: authorization_code, refresh_token,
	// client_credentials, token exchange, device_code and CIBA. Empty means authorization_code
	// and refresh_token.
	//
	// The long names are urn:ietf:params:oauth:grant-type:token-exchange,
	// urn:ietf:params:oauth:grant-type:device_code and urn:openid:params:grant-type:ciba.
	GrantTypes []string `yaml:"grant_types" json:"grant_types,omitempty" docs:"configuration.md#service-clients-client-credentials"`
	// Token exchange: Which tokens this app may exchange, and for which resources (RFC 8693).
	// Nothing is exchanged unless this allows it.
	TokenExchange *TokenExchange `yaml:"token_exchange" json:"token_exchange,omitempty" docs:"configuration.md#token-exchange"`
	// Authentication method: How the app authenticates at the token endpoint: none,
	// client_secret_basic, client_secret_post, private_key_jwt, tls_client_auth or
	// self_signed_tls_client_auth. Empty means chosen from what else is set.
	//
	// A secret allows client_secret_basic and _post, keys mean private_key_jwt, a
	// tls_client_auth_* key means tls_client_auth, and nothing means none.
	TokenEndpointAuthMethod string `yaml:"token_endpoint_auth_method" json:"token_endpoint_auth_method,omitempty" advanced:"true" docs:"configuration.md#client-authentication"`
	// Public keys: The app's public keys inline, as a JWK Set (JSON or YAML), for
	// private_key_jwt and self_signed_tls_client_auth. Set this or the JWKS URL.
	JWKS any `yaml:"jwks" json:"jwks,omitempty" advanced:"true" docs:"configuration.md#client-authentication"`
	// JWKS URL: An https URL where the app publishes its public keys, instead of inline keys.
	JWKSURI string `yaml:"jwks_uri" json:"jwks_uri,omitempty" example:"https://app.example.com/.well-known/jwks.json" advanced:"true" docs:"configuration.md#client-authentication"`
	// Certificate subject DN: For tls_client_auth, the subject DN the app's certificate must
	// have (`CN=worker,O=Example`). Set exactly one certificate identity.
	TLSClientAuthSubjectDN string `yaml:"tls_client_auth_subject_dn" json:"tls_client_auth_subject_dn,omitempty" example:"CN=worker,O=Example" needs:"mtls" advanced:"true" docs:"configuration.md#client-authentication"`
	// Certificate DNS name: For tls_client_auth, a DNS name the app's certificate must carry
	// as a subject alternative name. Set exactly one certificate identity.
	TLSClientAuthSANDNS string `yaml:"tls_client_auth_san_dns" json:"tls_client_auth_san_dns,omitempty" example:"worker.example.com" needs:"mtls" advanced:"true" docs:"configuration.md#client-authentication"`
	// Certificate URI: For tls_client_auth, a URI the app's certificate must carry as a
	// subject alternative name. Set exactly one certificate identity.
	TLSClientAuthSANURI string `yaml:"tls_client_auth_san_uri" json:"tls_client_auth_san_uri,omitempty" example:"https://worker.example.com" needs:"mtls" advanced:"true" docs:"configuration.md#client-authentication"`
	// Certificate IP address: For tls_client_auth, an IP address the app's certificate must
	// carry as a subject alternative name. Set exactly one certificate identity.
	TLSClientAuthSANIP string `yaml:"tls_client_auth_san_ip" json:"tls_client_auth_san_ip,omitempty" example:"192.0.2.10" needs:"mtls" advanced:"true" docs:"configuration.md#client-authentication"`
	// Certificate email: For tls_client_auth, an email address the app's certificate must
	// carry as a subject alternative name. Set exactly one certificate identity.
	TLSClientAuthSANEmail string `yaml:"tls_client_auth_san_email" json:"tls_client_auth_san_email,omitempty" example:"worker@example.com" needs:"mtls" advanced:"true" docs:"configuration.md#client-authentication"`
	// Certificate-bound tokens: Binds the app's access tokens to the TLS certificate it
	// presents at the token endpoint (RFC 8705). Every token request must then carry one.
	CertificateBoundTokens bool `yaml:"tls_client_certificate_bound_access_tokens" json:"tls_client_certificate_bound_access_tokens,omitempty" needs:"mtls" advanced:"true" docs:"configuration.md#client-authentication"`
	// Require pushed requests: Accepts the app's authorization requests only through the
	// pushed authorization request endpoint (RFC 9126).
	RequirePAR bool `yaml:"require_pushed_authorization_requests" json:"require_pushed_authorization_requests,omitempty" advanced:"true" docs:"configuration.md#authorization-request-hardening"`
	// Require signed requests: Accepts the app's authorization requests only as a request
	// object signed with one of its keys (RFC 9101). Needs public keys or a JWKS URL.
	RequireSignedRequestObject bool `yaml:"require_signed_request_object" json:"require_signed_request_object,omitempty" advanced:"true" docs:"configuration.md#authorization-request-hardening"`
	// Require DPoP: Refuses the app's token requests without a DPoP proof (RFC 9449), so all
	// its access tokens are bound to its key.
	DPoPBoundAccessTokens bool `yaml:"dpop_bound_access_tokens" json:"dpop_bound_access_tokens,omitempty" advanced:"true" docs:"configuration.md#authorization-request-hardening"`
	// Back-channel logout URL: Where the app is sent a logout token when a sign-in to it
	// ends. https, or http on a loopback address. Needs the authorization_code grant.
	BackchannelLogoutURI string `yaml:"backchannel_logout_uri" json:"backchannel_logout_uri,omitempty" example:"https://notes.example.com/backchannel-logout" docs:"configuration.md#back-channel-logout"`
	// Logout needs session: Sends the app only logout tokens that name a session (sid), not
	// those that end all of a user's sign-ins at once.
	BackchannelLogoutSessionRequired bool `yaml:"backchannel_logout_session_required" json:"backchannel_logout_session_required,omitempty" advanced:"true" docs:"configuration.md#back-channel-logout"`
	// CIBA delivery mode: How a CIBA app learns the user decided: poll (it asks the token
	// endpoint) or ping (it is notified). Push is not supported.
	BackchannelTokenDeliveryMode string `yaml:"backchannel_token_delivery_mode" json:"backchannel_token_delivery_mode,omitempty" default:"poll" docs:"configuration.md#ciba-sign-in-requests"`
	// CIBA notification URL: Where a ping mode CIBA app is notified that the user decided.
	// https, or http on a loopback address.
	BackchannelClientNotificationEndpoint string `yaml:"backchannel_client_notification_endpoint" json:"backchannel_client_notification_endpoint,omitempty" example:"https://helpdesk.example.com/ciba-ping" docs:"configuration.md#ciba-sign-in-requests"`
	// CIBA needs recent sign-in: The user can approve this app's CIBA requests only within
	// `account.reauth_window` of signing in, so an unattended signed-in browser can't.
	CIBARequireRecentLogin bool `yaml:"ciba_require_recent_login" json:"ciba_require_recent_login,omitempty" docs:"configuration.md#ciba-sign-in-requests"`
	// CIBA needs a second factor: The user can approve this app's CIBA requests only from a
	// sign-in with a second factor or a passkey.
	CIBARequireMFA bool `yaml:"ciba_require_mfa" json:"ciba_require_mfa,omitempty" docs:"configuration.md#ciba-sign-in-requests"`
	// Client roles: The app's own roles, by name, each with an access rule. They go in its
	// tokens' resource_access claim, under its client ID, with the roles scope.
	Roles RoleSet `yaml:"roles" json:"roles,omitempty" docs:"configuration.md#client-and-resource-roles"`
	// Groups claim: Lets the app ask for the groups scope, which puts the user's groups in its
	// tokens: names (every group, inherited ones too) or paths (/parent/child). Empty: no
	// groups scope.
	GroupsClaim string `yaml:"groups_claim" json:"groups_claim,omitempty" docs:"configuration.md#groups"`
	// Claims: Extra claims for the app's tokens, each from a user attribute, the user's
	// groups, an upstream claim or a fixed value.
	Claims []*ClaimMapper `yaml:"claims" json:"claims,omitempty" docs:"configuration.md#claim-mappers"`
	// Organization sign-in: `required` makes every sign-in for one of the user's
	// organizations; `optional`, only when the request names one or asks for the
	// organization scope. Empty means no organization sign-in.
	Organization string `yaml:"organization" json:"organization,omitempty" needs:"organizations" docs:"configuration.md#organizations"`
	// PKCE: Whether the app's authorization requests must carry a PKCE (S256) challenge:
	// required or optional. Only a confidential app may make it optional, and a challenge it
	// sends is still checked.
	//
	// optional is refused for public clients: without a secret or keys, PKCE is all that
	// binds the code to the app that asked for it.
	PKCE string `yaml:"pkce" json:"pkce,omitempty" default:"required" advanced:"true" docs:"configuration.md#pkce"`

	secretDigest []byte
	authMethod   string
	jwks         *jose.JSONWebKeySet
}

// Resource is a protected API. Its URL becomes the access token's aud.
type Resource struct {
	// URL: The API's URL, which becomes its access tokens' audience (aud). https, or http for
	// localhost only, with no query or fragment; the scheme and host are lower-cased.
	URL string `yaml:"url" json:"url,omitempty" example:"https://api.example.com/notes" docs:"configuration.md#resources"`
	// Name: The API's name as people see it on the consent page. Empty means the URL.
	Name string `yaml:"name" json:"name,omitempty" example:"Notes API" docs:"configuration.md#resources"`
	// Scopes: The scopes apps may request for this API. A request for the API that asks for
	// no scopes gets all of them.
	Scopes []string `yaml:"scopes" json:"scopes,omitempty" docs:"configuration.md#resources"`
	// Who may get tokens: The access rule users must match to get tokens for this API.
	// Required.
	Access *Access `yaml:"access" json:"access,omitempty" docs:"configuration.md#roles-and-access-rules"`
	// Theme: The theme for sign-ins to this API, by name, when the app sets none. Empty means
	// `ui.theme`.
	Theme string `yaml:"theme" json:"theme,omitempty" example:"notes" docs:"theming.md#choosing-a-theme"`
	// Required ACR level: The level from `acr.levels` a sign-in must reach to get tokens for
	// this API. Users short of it are asked for a second factor. Empty requires none.
	RequireACR string `yaml:"require_acr" json:"require_acr,omitempty" needs:"acr" docs:"configuration.md#acr-levels-and-step-up"`
	// Signing algorithm: Signs access tokens for this API. Empty means `signing.default`.
	SigningAlg string `yaml:"signing_alg" json:"signing_alg,omitempty" example:"RS256" docs:"signing.md#choosing-per-client-or-resource"`
	// Introspection credentials: A client ID and secret the API's server uses to call the
	// introspection endpoint (RFC 7662). It then sees only tokens issued for this API.
	Introspection *Credentials `yaml:"introspection" json:"introspection,omitempty" docs:"resource-servers.md#introspection"`
	// Resource roles: The API's own roles, by name, each with an access rule. They go in its
	// access tokens' resource_access claim, under its URL, with the roles scope.
	Roles RoleSet `yaml:"roles" json:"roles,omitempty" docs:"configuration.md#client-and-resource-roles"`
	// Claims: Extra claims for the API's access tokens, each from a user attribute, the
	// user's groups, an upstream claim or a fixed value.
	Claims []*ClaimMapper `yaml:"claims" json:"claims,omitempty" docs:"configuration.md#claim-mappers"`
}

func (r *Resource) DisplayName() string {
	if r.Name != "" {
		return r.Name
	}
	return r.URL
}

type CIMD struct {
	// Client metadata documents: Treats an `https://` client ID as a client metadata
	// document, fetched from its URL. On when allowed hosts are listed.
	Enabled *bool `yaml:"enabled" docs:"configuration.md#cimd-client-metadata-documents"`
	// Allowed hosts: The hosts whose client metadata documents Gatehouse will fetch. Empty
	// means none, which turns the feature off.
	AllowedHosts []string `yaml:"allowed_hosts" docs:"configuration.md#cimd-client-metadata-documents"`
	// Extra redirect hosts: Hosts these apps' redirect URIs may use besides the client ID's
	// own host.
	RedirectHosts []string `yaml:"redirect_hosts" docs:"configuration.md#cimd-client-metadata-documents"`
	// Allow loopback redirects: Lets these apps use loopback redirect URIs, as native apps
	// and command-line tools do. Consent is always asked for them.
	AllowLoopbackRedirect *bool `yaml:"allow_loopback_redirects" default:"true" docs:"configuration.md#cimd-client-metadata-documents"`
	// Hosts that skip consent: Apps whose client ID is on one of these hosts are treated as
	// first party and skip the consent page, except with loopback redirects.
	ConsentSkipHosts []string `yaml:"consent_skip_hosts" docs:"configuration.md#cimd-client-metadata-documents"`
	// Largest document: The most a metadata document may hold; a bigger one is refused.
	MaxBytes int64 `yaml:"max_bytes" default:"16384" unit:"bytes" advanced:"true" docs:"configuration.md#cimd-client-metadata-documents"`
	// Fetch timeout: How long one fetch of a metadata document may take.
	Timeout Duration `yaml:"timeout" default:"5s" advanced:"true" docs:"configuration.md#cimd-client-metadata-documents"`
	// Shortest cache time: The least time a fetched document is kept, whatever its
	// Cache-Control max-age says.
	CacheMin Duration `yaml:"cache_min" default:"5m" advanced:"true" docs:"configuration.md#cimd-client-metadata-documents"`
	// Longest cache time: The most time a fetched document is kept before it is fetched
	// again, whatever its Cache-Control max-age says.
	CacheMax Duration `yaml:"cache_max" default:"24h" advanced:"true" docs:"configuration.md#cimd-client-metadata-documents"`
	// Failure cache time: How long a document that couldn't be fetched or was refused is
	// remembered before it is tried again.
	NegativeCache Duration `yaml:"negative_cache" default:"1m" advanced:"true" docs:"configuration.md#cimd-client-metadata-documents"`
	// Theme: The theme for these apps' sign-in pages, by name. Empty means `ui.theme`.
	Theme string `yaml:"theme" example:"default" docs:"configuration.md#cimd-client-metadata-documents"`
}

type DCR struct {
	// Dynamic client registration: Serves `<issuer>/register` (RFC 7591), where anyone can
	// register an app. Prefer client metadata documents where you can.
	Enabled bool `yaml:"enabled" docs:"configuration.md#dcr-dynamic-client-registration"`
	// Redirect hosts: The hosts registered apps' https redirect URIs may use. Empty means only
	// loopback redirects can register.
	RedirectHosts []string `yaml:"redirect_hosts" docs:"configuration.md#dcr-dynamic-client-registration"`
	// Allow loopback redirects: Lets registered apps use loopback redirect URIs, as native
	// apps and command-line tools do.
	AllowLoopbackRedirect *bool `yaml:"allow_loopback_redirects" default:"true" docs:"configuration.md#dcr-dynamic-client-registration"`
	// Registered app limit: The most registered apps the realm keeps, at most half of them
	// not yet used. At the limit, a registration replaces the oldest unused app that is over
	// 30 minutes old.
	//
	// Unused apps are also capped at 5 per network and 10 per IPv6 /48
	// (store.CreateDCRClientCapped).
	MaxClients int `yaml:"max_clients" default:"50" unit:"apps" advanced:"true" docs:"configuration.md#dcr-dynamic-client-registration"`
}

type Tokens struct {
	// Access token lifetime: How long an access token works.
	AccessTTL Duration `yaml:"access_ttl" default:"10m" docs:"configuration.md#tokens"`
	// ID token lifetime: How long an ID token is valid (its exp).
	IDTokenTTL Duration `yaml:"id_token_ttl" default:"10m" docs:"configuration.md#tokens"`
	// Refresh token idle time: How long a refresh token works without being used. Must not
	// be longer than the refresh token lifetime.
	RefreshSliding Duration `yaml:"refresh_sliding_ttl" default:"336h" docs:"configuration.md#tokens"`
	// Refresh token lifetime: The most time a grant's refresh tokens keep working, however
	// often they are used.
	RefreshAbsolute Duration `yaml:"refresh_absolute_ttl" default:"2160h" docs:"configuration.md#tokens"`
	// Authorization code lifetime: How long an authorization code can be exchanged for
	// tokens.
	CodeTTL Duration `yaml:"code_ttl" default:"2m" advanced:"true" docs:"configuration.md#tokens"`
	// Device code lifetime: How long a device authorization (RFC 8628) waits for the user to
	// enter the code.
	DeviceCodeTTL Duration `yaml:"device_code_ttl" default:"10m" docs:"configuration.md#tokens"`
	// CIBA request lifetime: How long a CIBA sign-in request waits for the user, and the most
	// an app's requested_expiry may ask for.
	CIBARequestTTL Duration `yaml:"ciba_request_ttl" default:"5m" docs:"configuration.md#tokens"`
	// Sign-in page lifetime: How long a sign-in or consent page stays usable once opened.
	InteractionTTL Duration `yaml:"interaction_ttl" default:"15m" advanced:"true" docs:"configuration.md#tokens"`
	// Session idle time: How long a browser session lasts without being used.
	SessionIdle Duration `yaml:"session_idle_ttl" default:"24h" docs:"configuration.md#tokens"`
	// Session lifetime: The most time a browser session lasts, however often it is used.
	SessionMax Duration `yaml:"session_max_ttl" default:"336h" docs:"configuration.md#tokens"`
}

// PAR is pushed authorization requests (RFC 9126).
type PAR struct {
	// Require pushed requests: Accepts authorization requests only through the pushed
	// authorization request endpoint, for every app in the realm.
	Required bool `yaml:"required" docs:"configuration.md#par-pushed-authorization-requests"`
	// Request URI lifetime: How long a pushed request's request_uri can be used.
	RequestURITTL Duration `yaml:"request_uri_ttl" default:"1m" min:"5s" max:"10m" advanced:"true" docs:"configuration.md#par-pushed-authorization-requests"`
}

// DPoP is proof of possession for tokens (RFC 9449).
type DPoP struct {
	// Require DPoP nonces: Makes apps include a nonce Gatehouse handed out (the DPoP-Nonce
	// header) in every DPoP proof, so proofs can't be made ahead of time.
	RequireNonce bool `yaml:"require_nonce" docs:"configuration.md#dpop-proof-of-possession"`
	// Nonce lifetime: How long a DPoP nonce is accepted.
	NonceTTL Duration `yaml:"nonce_ttl" default:"5m" min:"10s" max:"1h" advanced:"true" docs:"configuration.md#dpop-proof-of-possession"`
	// Proof age limit: How old a DPoP proof's iat may be.
	ProofMaxAge Duration `yaml:"proof_max_age" default:"5m" min:"10s" max:"1h" advanced:"true" docs:"configuration.md#dpop-proof-of-possession"`
}

type UI struct {
	// Custom UI folder: Serves your own build of the UI from this folder instead of the
	// embedded one. Relative paths are from the config file's folder.
	Dir string `yaml:"dir" example:"ui/dist" advanced:"true" docs:"theming.md#replacing-the-ui"`
	// Themes folder: The folder holding your theme folders (`<name>/theme.json`, a logo,
	// extra CSS). Relative paths are from the config file's folder.
	ThemesDir string `yaml:"themes_dir" example:"themes" docs:"theming.md#choosing-a-theme"`
	// Default theme: The theme for pages and emails, by name, when the app or API sets none.
	Theme string `yaml:"theme" default:"default" docs:"theming.md#choosing-a-theme"`
}

type RateLimits struct {
	// Authorize limit: Requests per client address per minute to `/authorize`, upstream
	// sign-in and callback, `/resume` and `/account`.
	Authorize int `yaml:"authorize" default:"60" unit:"requests per minute" advanced:"true" docs:"configuration.md#rate-limits"`
	// Token limit: Requests per client address per minute to `/token`, `/revoke`,
	// `/introspect`, `/device_authorization` and `/bc-authorize`.
	Token int `yaml:"token" default:"120" unit:"requests per minute" advanced:"true" docs:"configuration.md#rate-limits"`
	// API limit: Requests per client address per minute to the UI's JSON API, `/userinfo`,
	// `/logout` and the admin API.
	API int `yaml:"api" default:"120" unit:"requests per minute" advanced:"true" docs:"configuration.md#rate-limits"`
	// Registration limit: Requests per client address per minute to `/register`.
	Register int `yaml:"register" default:"10" unit:"requests per minute" advanced:"true" docs:"configuration.md#rate-limits"`
	// Sign-in limit: Requests per client address per minute for passwords, second factors,
	// passkeys, sign-up, email links, password changes and device codes.
	Login int `yaml:"login" default:"20" unit:"requests per minute" advanced:"true" docs:"configuration.md#rate-limits"`
	// SCIM limit: Requests per client address per minute to the SCIM provisioning API.
	SCIM int `yaml:"scim" default:"600" unit:"requests per minute" advanced:"true" docs:"configuration.md#rate-limits"`
}

type Admin struct {
	// Admin token hash: The admin API's bearer token, hashed: `sha256:<hex>` from `gatehouse
	// secret`. Set this or the token file; without either, the API takes only console
	// sessions.
	TokenHash string `yaml:"token_hash" file:"token_file" docs:"configuration.md#admin"`
	// Admin token file: A file holding the plaintext admin token, instead of the token hash.
	// Relative paths are from the config file's folder.
	TokenFile string `yaml:"token_file" example:"secrets/admin-token" docs:"configuration.md#admin"`
	// Runtime entries in the database: `true` keeps clients, resources and roles made in the
	// console, API or CLI in the database; `false` writes them to the config file and ignores
	// the database's. Left out, they go in the file and the database's still work.
	//
	// Unset: RuntimeEnabled is true and RuntimeChosen false; `gatehouse config adopt` sets
	// false after moving the database's entries into the file.
	RuntimeConfig *bool `yaml:"runtime_config" advanced:"true" docs:"admin.md#clients-resources-and-roles"`
	// Admin console: Who may use the admin web console (`<issuer>/admin/`), and at which
	// level. The console is on when any of its rules is set.
	Console *Console `yaml:"console" docs:"admin.md#admin-console"`

	digest []byte
}

func (a *Admin) Enabled() bool { return a.digest != nil }

func (a *Admin) Check(token string) bool { return checkDigest(a.digest, token) }

func subtleEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// Local is password sign-in, accounts created in Gatehouse itself.
type Local struct {
	// Password accounts: Lets people sign in with a password to accounts kept in Gatehouse
	// itself.
	Enabled *bool `yaml:"enabled" default:"true" docs:"configuration.md#local-accounts"`
	// Sign-up: Who may create an account: `invite` (only admins, with the CLI or the admin
	// API), `domains` (anyone with a verified address at a sign-up domain) or
	// `open` (anyone).
	Signup string `yaml:"signup" default:"invite" docs:"configuration.md#local-accounts"`
	// Sign-up domains: The email domains people may sign up with when sign-up is `domains`
	// (`example.com`). Needs email, since the address must be verified.
	SignupDomains []string `yaml:"signup_domains" docs:"configuration.md#local-accounts"`
	// Require a verified email: Refuses password sign-in until the account's email address
	// is verified. Needs email; left out, it is on exactly when email is set up.
	RequireVerifiedEmail *bool `yaml:"require_verified_email" docs:"configuration.md#local-accounts"`
	// Minimum password length (old name): The older name of `passwords.min_length`; set one
	// or the other.
	PasswordMinLength int `yaml:"password_min_length" default:"10" min:"8" unit:"characters" advanced:"true" docs:"configuration.md#passwords"`
	// Wrong passwords per network: How many wrong passwords an account takes from one
	// network before password sign-in from there pauses. Ten times as many from everywhere
	// pause sign-in from new networks too.
	//
	// It is also the second-factor code budget, for the whole account (throttle.go).
	MaxFailedLogins int `yaml:"max_failed_logins" default:"5" unit:"attempts" docs:"configuration.md#local-accounts"`
	// Pause after wrong passwords: How long password sign-in stays paused once the wrong
	// password limit is reached, and how long wrong guesses are counted for.
	Lockout Duration `yaml:"lockout" default:"15m" docs:"security.md#lockout"`
	// Email the owner about guessing: Emails the account's owner when guessing pauses
	// password sign-in from new networks, or a day's wrong passwords reach the alert level.
	//
	// A wrong second-factor code always emails: whoever enters one has the password.
	NotifyUser *bool `yaml:"notify_user" default:"true" docs:"configuration.md#local-accounts"`
	// Email link lifetime: How long verification, email change and admin reset links work.
	LinkTTL Duration `yaml:"link_ttl" default:"24h" docs:"configuration.md#local-accounts"`
	// Password reset link lifetime: How long a forgot-password link works.
	ResetTTL Duration `yaml:"reset_ttl" default:"1h" docs:"configuration.md#local-accounts"`
	// Invite link lifetime: How long an invitation link works, for accounts and
	// organizations.
	InviteTTL Duration `yaml:"invite_ttl" default:"168h" docs:"configuration.md#local-accounts"`
	// Email code sign-in: Passwordless sign-in with a one-time code sent by email. Needs
	// email.
	EmailCode EmailCode `yaml:"email_code" docs:"configuration.md#local-accounts"`
	// Magic link sign-in: Adds a sign-in link to the email code's email; it signs in only in
	// the browser that asked. Needs email.
	MagicLink MagicLink `yaml:"magic_link" docs:"configuration.md#local-accounts"`
}

// Notify says whether the owner is emailed when guessing trips the account's throttle.
func (l *Local) Notify() bool { return l.NotifyUser == nil || *l.NotifyUser }

// Passkeys are WebAuthn credentials: a sign-in method on their own and a second factor.
type Passkeys struct {
	// Passkeys: Lets people sign in with a passkey, and use one as a second factor. Turn it
	// off for an issuer that is an IP address.
	Enabled *bool `yaml:"enabled" default:"true" docs:"configuration.md#passkeys"`
	// Relying party ID: The domain passkeys are bound to: the issuer's host or a parent domain
	// of it. Empty means the issuer's host.
	RPID string `yaml:"rp_id" example:"auth.example.com" advanced:"true" docs:"configuration.md#passkeys"`
	// Relying party name: The name passkey prompts show; it is also the name in email
	// subjects.
	RPName string `yaml:"rp_name" default:"Gatehouse" docs:"configuration.md#passkeys"`
}

// Account is what users may change themselves.
type Account struct {
	// Allow account deletion: Lets people delete their own account on the account page.
	AllowDelete *bool `yaml:"allow_delete" default:"true" docs:"configuration.md#account"`
	// Allow linking providers: Lets people add upstream provider sign-ins to their account.
	AllowLink *bool `yaml:"allow_link" default:"true" docs:"configuration.md#account"`
	// Re-authentication window: Sensitive changes on the account page need a sign-in this
	// recent; an older one is asked to sign in again.
	ReauthWindow Duration `yaml:"reauth_window" default:"10m" docs:"configuration.md#account"`
}

// SMTP sends verification, reset and invite emails. Without it, admins hand out links.
type SMTP struct {
	// SMTP host: The mail server Gatehouse sends email through. Setting it turns email on.
	Host string `yaml:"host" example:"smtp.example.com" docs:"configuration.md#smtp"`
	// SMTP port: The mail server's port. Empty means 587 with starttls, 465 with tls and 25
	// with none.
	Port int `yaml:"port" docs:"configuration.md#smtp"`
	// SMTP user name: The user name to sign in to the mail server with. Empty sends without
	// signing in.
	Username string `yaml:"username" example:"gatehouse@example.com" docs:"configuration.md#smtp"`
	// SMTP password: The password for the SMTP user name. Use `${NAME}` or the password file
	// to keep it out of the config file.
	Password string `yaml:"password" file:"password_file" docs:"configuration.md#smtp"`
	// SMTP password file: A file holding the SMTP password, instead of the password.
	// Relative paths are from the config file's folder.
	PasswordFile string `yaml:"password_file" example:"secrets/smtp-password" docs:"configuration.md#smtp"`
	// Sender: The address emails come from, with a display name if you like. Required.
	From string `yaml:"from" example:"Gatehouse <gatehouse@example.com>" docs:"configuration.md#smtp"`
	// SMTP TLS: `starttls`, `tls` (implicit TLS, usually port 465) or `none` (for a relay on
	// the same machine only).
	TLS string `yaml:"tls" default:"starttls" docs:"configuration.md#smtp"`
}

func (s *SMTP) Enabled() bool { return s.Host != "" }

// SendGrid sends the account emails through Twilio SendGrid's Mail Send API instead of
// SMTP. (SendGrid's SMTP relay works with smtp: too: host smtp.sendgrid.net, username
// apikey, the API key as the password.)
type SendGrid struct {
	// SendGrid API key: A SendGrid API key with the Mail Send permission. Setting it (or the
	// key file) turns email on.
	APIKey string `yaml:"api_key" file:"api_key_file" docs:"configuration.md#sendgrid"`
	// SendGrid API key file: A file holding the SendGrid API key, instead of the key.
	// Relative paths are from the config file's folder.
	APIKeyFile string `yaml:"api_key_file" example:"secrets/sendgrid-key" docs:"configuration.md#sendgrid"`
	// Sender: The address emails come from: a verified sender or an address on an
	// authenticated domain. Required.
	From string `yaml:"from" example:"Gatehouse <gatehouse@example.com>" docs:"configuration.md#sendgrid"`
	// SendGrid region: `global` (api.sendgrid.com) or `eu` (api.eu.sendgrid.com, for an
	// EU-pinned subuser).
	Region string `yaml:"region" default:"global" docs:"configuration.md#sendgrid"`
	// API timeout: How long one call to the SendGrid API may take.
	Timeout Duration `yaml:"timeout" default:"10s" min:"1s" max:"1m" advanced:"true" docs:"configuration.md#sendgrid"`
}

func (s *SendGrid) Enabled() bool { return s.APIKey != "" || s.APIKeyFile != "" }

// TwilioEmail sends the account emails through the Twilio Email API
// (https://comms.twilio.com/v1/Emails) instead of SMTP.
type TwilioEmail struct {
	// Twilio API key SID: An API key SID (SK...) or the account SID (AC...). Setting it turns
	// email on.
	APIKeySID string `yaml:"api_key_sid" file:"api_key_sid_file" docs:"configuration.md#twilio-email"`
	// Twilio API key SID file: A file holding the API key SID, instead of api_key_sid.
	// Relative paths are from the config file's folder.
	APIKeySIDFile string `yaml:"api_key_sid_file" example:"secrets/twilio-sid" docs:"configuration.md#twilio-email"`
	// Twilio API key secret: The API key's secret, or the auth token with an account SID.
	APIKeySecret string `yaml:"api_key_secret" file:"api_key_secret_file" docs:"configuration.md#twilio-email"`
	// Twilio API key secret file: A file holding the API key secret, instead of the secret.
	// Relative paths are from the config file's folder.
	APIKeySecretFile string `yaml:"api_key_secret_file" example:"secrets/twilio-secret" docs:"configuration.md#twilio-email"`
	// Sender: The address emails come from, with a display name, on a domain verified in the
	// Twilio Console. Plain ASCII only.
	From string `yaml:"from" example:"Gatehouse <gatehouse@example.com>" docs:"configuration.md#twilio-email"`
	// API timeout: How long one call to the Twilio Email API may take.
	Timeout Duration `yaml:"timeout" default:"10s" min:"1s" max:"1m" advanced:"true" docs:"configuration.md#twilio-email"`
}

func (t *TwilioEmail) Enabled() bool { return t.APIKeySID != "" || t.APIKeySIDFile != "" }

// MailEnabled reports whether Gatehouse can send email (smtp, sendgrid or twilio_email).
func (c *Config) MailEnabled() bool {
	return c.SMTP.Enabled() || c.SendGrid.Enabled() || c.TwilioEmail.Enabled()
}

// Redis is optional state shared by several instances: the request rate limits, the hourly
// email allowances and the once-per-period security notices, which are otherwise counted in
// each instance's memory. If Redis can't be reached, each instance counts on its own until
// it can.
type Redis struct {
	// Redis URL: `redis://host:port/db`, or `rediss://` for TLS. Setting it shares rate limits
	// and email allowances between instances.
	URL string `yaml:"url" example:"rediss://redis.example.com:6380/0" docs:"configuration.md#redis"`
	// Redis password: The Redis password, unless the URL has one. Use `${NAME}` or the
	// password file to keep it out of the config file.
	Password string `yaml:"password" file:"password_file" docs:"configuration.md#redis"`
	// Redis password file: A file holding the Redis password, instead of the password.
	// Relative paths are from the config file's folder.
	PasswordFile string `yaml:"password_file" example:"secrets/redis-password" docs:"configuration.md#redis"`
	// Key prefix: Starts every key Gatehouse writes in Redis, so it can share a database.
	KeyPrefix string `yaml:"key_prefix" default:"gatehouse:" advanced:"true" docs:"configuration.md#redis"`
}

func (r *Redis) Enabled() bool { return r.URL != "" }

type Config struct {
	// Issuer URL: The public URL every endpoint lives under, and the iss of every token.
	// https (http for localhost only), ASCII only; it may have a path. Required.
	Issuer string `yaml:"issuer" example:"https://auth.example.com" docs:"configuration.md#issuer-listen-data"`
	// Listen address: The address and port the server listens on, as `host:port` or
	// `:port`. Server-wide.
	Listen string `yaml:"listen" default:":8080" example:"127.0.0.1:8080" docs:"configuration.md#issuer-listen-data"`
	// Data folder: Holds the SQLite database, the signing keys and `secret.key`. Empty means
	// `$GATEHOUSE_DATA_DIR`, else `data` beside the config file.
	DataDir string `yaml:"data_dir" example:"/var/lib/gatehouse" docs:"configuration.md#issuer-listen-data"`
	// Database: A SQLite file, or a PostgreSQL URL (`postgres://...?sslmode=verify-full`).
	// Empty means `gatehouse.db` in the data folder.
	Database string `yaml:"database" example:"postgres://gatehouse@db.example.com/gatehouse?sslmode=verify-full" docs:"configuration.md#databases"`
	// Signing: The algorithms and keys tokens are signed with.
	Signing Signing `yaml:"signing" docs:"signing.md"`
	// Trusted proxies: Addresses or CIDR ranges of the proxies whose `X-Forwarded-For` (and
	// client certificate header) Gatehouse trusts. Empty trusts none.
	TrustedProxies []string `yaml:"trusted_proxies" docs:"configuration.md#issuer-listen-data"`
	// Upstream providers: External identity providers people sign in with: OpenID Connect,
	// plain OAuth 2.0 (such as GitHub) or SAML.
	Upstreams []*Upstream `yaml:"upstreams" docs:"configuration.md#upstreams"`
	// Clients: The apps that sign people in or get tokens: web apps, command-line tools,
	// devices and services.
	Clients []*Client `yaml:"clients" docs:"configuration.md#clients"`
	// Resources: The APIs apps get access tokens for. Each URL becomes its tokens' audience.
	Resources []*Resource `yaml:"resources" docs:"configuration.md#resources"`
	// Roles: The realm's roles, by name, each with an access rule. They go in every access
	// token's roles claim.
	Roles RoleSet `yaml:"roles" docs:"configuration.md#roles-and-access-rules"`
	// Groups: Groups of users that access rules and roles can name, with their members given
	// by a rule.
	Groups []*Group `yaml:"groups" docs:"configuration.md#groups"`
	// User attributes: Custom fields kept for each user, set by admins and, where allowed, by
	// the users themselves.
	Attributes []*Attribute `yaml:"attributes" docs:"configuration.md#custom-user-attributes"`
	// Organizations: Business customers in the realm, each with its members, roles and
	// email domains.
	Organizations Organizations `yaml:"organizations" docs:"organizations.md"`
	// Client metadata documents: Apps whose client ID is an `https://` URL, registered by the
	// document at that URL.
	CIMD CIMD `yaml:"cimd" docs:"configuration.md#cimd-client-metadata-documents"`
	// Dynamic client registration: Lets apps register themselves at `/register`.
	DCR DCR `yaml:"dcr" docs:"configuration.md#dcr-dynamic-client-registration"`
	// Tokens and sessions: How long tokens, codes and browser sessions last.
	Tokens Tokens `yaml:"tokens" docs:"configuration.md#tokens"`
	// User interface: Where the UI and its themes come from, and the default theme.
	UI UI `yaml:"ui" docs:"configuration.md#ui"`
	// Rate limits: How many requests each client address may make per minute, by endpoint.
	// Server-wide.
	RateLimits RateLimits `yaml:"rate_limits" docs:"configuration.md#rate-limits"`
	// Admin: The admin API's token, the admin console, and where runtime changes are kept.
	Admin Admin `yaml:"admin" docs:"configuration.md#admin"`
	// Password accounts: Accounts kept in Gatehouse itself: sign-up, throttling, email links
	// and passwordless sign-in by email.
	Local Local `yaml:"local" docs:"configuration.md#local-accounts"`
	// Passkeys: Sign-in with passkeys (WebAuthn), on their own or as a second factor.
	Passkeys Passkeys `yaml:"passkeys" docs:"configuration.md#passkeys"`
	// Account page: What people may change on their own account.
	Account Account `yaml:"account" docs:"configuration.md#account"`
	// SMTP: Sends email through a mail server. Configure one of SMTP, SendGrid and Twilio
	// Email; without any, admins hand out links.
	SMTP SMTP `yaml:"smtp" docs:"configuration.md#smtp"`
	// SendGrid: Sends email through Twilio SendGrid's Mail Send API instead of SMTP.
	SendGrid SendGrid `yaml:"sendgrid" docs:"configuration.md#sendgrid"`
	// Twilio Email: Sends email through the Twilio Email API instead of SMTP.
	TwilioEmail TwilioEmail `yaml:"twilio_email" docs:"configuration.md#twilio-email"`
	// Client certificates: How client TLS certificates reach Gatehouse from the proxy in
	// front, for certificate client authentication. Server-wide.
	MTLS MTLS `yaml:"mtls" docs:"configuration.md#mtls-client-certificates"`
	// Redis: Shares rate limits, email allowances and security notices between instances.
	// Optional; without it each instance counts on its own. Server-wide.
	Redis Redis `yaml:"redis" docs:"configuration.md#redis"`
	// Pushed authorization requests: Settings for the PAR endpoint (RFC 9126).
	PAR PAR `yaml:"par" docs:"configuration.md#par-pushed-authorization-requests"`
	// DPoP: Settings for proof-of-possession tokens (RFC 9449).
	DPoP DPoP `yaml:"dpop" docs:"configuration.md#dpop-proof-of-possession"`
	// Password policy: How long passwords must be, which are refused, and what happens when
	// one is guessed wrong.
	Passwords Passwords `yaml:"passwords" docs:"configuration.md#passwords"`
	// Account lockout: Locks password and code sign-in to an account after repeated wrong
	// guesses from anywhere. Off unless a limit is set.
	Lockout Lockout `yaml:"lockout" docs:"configuration.md#account-lockout"`
	// Captcha: Asks people to pass a captcha before sign-up, sign-in and similar requests.
	// Off unless a provider is set.
	Captcha Captcha `yaml:"captcha" docs:"configuration.md#captcha"`
	// Text messages: Sends codes and notices by SMS. Off unless a provider is set.
	SMS SMS `yaml:"sms" docs:"configuration.md#sms"`
	// Second-factor policy: Who must use a second factor, and which kinds are offered.
	MFA MFA `yaml:"mfa" docs:"configuration.md#mfa-policy-and-terms"`
	// ACR levels: Named assurance levels sign-ins reach, which apps and APIs can ask for or
	// require.
	ACR ACR `yaml:"acr" docs:"configuration.md#acr-levels-and-step-up"`
	// Terms of service: Terms everyone accepts once at sign-in, and again for each new
	// version.
	Terms Terms `yaml:"terms" docs:"configuration.md#mfa-policy-and-terms"`
	// Languages: The languages pages and emails are offered in, and the default one.
	I18n I18n `yaml:"i18n" docs:"configuration.md#localization"`
	// Webhooks: HTTP endpoints the realm's audited events are sent to, signed.
	Webhooks []*Webhook `yaml:"webhooks" docs:"configuration.md#webhooks"`
	// Prometheus metrics: Serves metrics and health checks on a listener of their own. Off
	// unless its address is set. Server-wide.
	Metrics Metrics `yaml:"metrics" docs:"configuration.md#metrics"`
	// OpenTelemetry: Exports metrics and traces to an OTLP collector. Off unless an endpoint
	// is set. Server-wide.
	Telemetry Telemetry `yaml:"telemetry" docs:"configuration.md#telemetry"`
	// LDAP directories: LDAP or Active Directory servers people sign in to with the password
	// form.
	LDAP []*LDAP `yaml:"ldap" docs:"directory.md#ldap-and-active-directory"`
	// SCIM provisioning: The SCIM 2.0 service at `/scim/v2`, where an identity provider
	// creates and updates users and groups.
	SCIM SCIM `yaml:"scim" docs:"directory.md#scim-20-provisioning"`
	// SAML identity provider: Gatehouse as a SAML 2.0 identity provider, for the SAML service
	// providers.
	SAML SAML `yaml:"saml" docs:"saml.md#gatehouse-as-an-identity-provider"`
	// SAML service providers: The applications that sign people in with Gatehouse over SAML
	// 2.0.
	SAMLServiceProviders []*SAMLServiceProvider `yaml:"saml_service_providers" docs:"saml.md#gatehouse-as-an-identity-provider"`
	// Secret key file: The key that encrypts stored secrets such as TOTP secrets and queued
	// mail. Generated if missing; back it up, and give every instance the same one. Empty
	// means `secret.key` in the data folder.
	//
	// It also seals DPoP nonces and keys the Redis key HMACs. Server-wide.
	SecretKeyFile string `yaml:"secret_key_file" example:"/var/lib/gatehouse/secret.key" docs:"configuration.md#issuer-listen-data"`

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
	expanded, missing := expandEnv(string(raw))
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
	if err := c.finishInApp(cl); err != nil {
		return fmt.Errorf("client %s: %w", cl.ID, err)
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
