package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Imposter/gatehouse/internal/cimd"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

type clientKind string

const (
	kindConfig clientKind = "config"
	kindCIMD   clientKind = "cimd"
	kindDCR    clientKind = "dcr"
)

// client is the common view of configured, metadata-document and registered clients.
type client struct {
	ID                     string
	Name                   string
	Kind                   clientKind
	Host                   string // the client_id host, for metadata-document clients
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	ExtraScopes            []string
	Resources              []string // allowed resources; empty means any configured one
	Access                 *config.Access
	FirstParty             bool
	InApp                  bool                // signs people in on its own screens (in_app_sign_in; configured clients only)
	PasskeyOrigins         []string            // where its passkey answers come from, in the app
	Attestation            *config.Attestation // what its app must prove about itself, or nil
	Theme                  string
	SigningAlg             string // for ID tokens, and access tokens without a resource; "" = default
	GrantTypes             []string
	AuthMethods            []string              // token endpoint authentication methods it may use
	JWKS                   *jose.JSONWebKeySet   // its public keys, inline
	JWKSURI                string                // or where it publishes them
	TLSKind, TLSValue      string                // the certificate identity of a tls_client_auth client
	BoundTokens            bool                  // access tokens bound to its certificate (RFC 8705)
	Exchange               *config.TokenExchange // its token exchange policy (RFC 8693), or nil
	RequirePAR             bool                  // authorization requests only through PAR (RFC 9126)
	RequireACR             string                // the acr level its sign-ins must reach
	RequireSigned          bool                  // authorization requests only as signed request objects (RFC 9101)
	DPoPBound              bool                  // every token request must carry a DPoP proof (RFC 9449)
	PKCEOptional           bool                  // authorization requests may leave out the PKCE challenge (confidential clients only)
	// Back-channel logout (OpenID Connect Back-Channel Logout 1.0): where its logout tokens
	// go, and whether each must name a session.
	BackchannelLogoutURI             string
	BackchannelLogoutSessionRequired bool
	// CIBA: poll or ping, the ping endpoint, and what the approving sign-in must be.
	CIBAMode, CIBANotifyURI  string
	CIBARecentLogin, CIBAMFA bool
	public                   bool
	checkSecret              func(string) bool
	// Config is the client's configuration, for a configured client (nil for the others).
	Config *config.Client
}

func (c *client) allowsGrant(gt string) bool { return slices.Contains(c.GrantTypes, gt) }

func (c *client) allowsAuth(method string) bool { return slices.Contains(c.AuthMethods, method) }

var defaultGrants = []string{config.GrantAuthCode, config.GrantRefresh}

var errUnknownClient = errors.New("unknown client")

// clientRefused says why a client_id didn't resolve, for the logs and the audit log (never
// for the page, which only says the app isn't allowed). errors.Is(err, errUnknownClient).
type clientRefused struct{ reason string }

func (e *clientRefused) Error() string        { return "unknown client: " + e.reason }
func (e *clientRefused) Is(target error) bool { return target == errUnknownClient }

func refusedClient(reason string) error { return &clientRefused{reason: reason} }

// refusalReason is the reason in err, if it is a clientRefused.
func refusalReason(err error) string {
	var cr *clientRefused
	if errors.As(err, &cr) {
		return cr.reason
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func (s *Server) resolveClient(ctx context.Context, id string) (*client, error) {
	if id == "" {
		return nil, refusedClient("no client_id")
	}
	if c := s.cfg().Client(id); c != nil {
		cl := &client{
			ID: c.ID, Name: c.Name, Kind: kindConfig,
			RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
			ExtraScopes: c.Scopes, Resources: c.Resources, Access: c.Access,
			FirstParty: c.FirstParty, InApp: c.InAppSignIn, PasskeyOrigins: c.PasskeyOrigins, Attestation: c.Attestation, Theme: c.Theme, SigningAlg: c.SigningAlg,
			GrantTypes: c.GrantTypes, AuthMethods: c.AuthMethods(), JWKS: c.KeySet(), JWKSURI: c.JWKSURI,
			BoundTokens: c.CertificateBoundTokens, Exchange: c.TokenExchange,
			RequirePAR: c.RequirePAR, RequireACR: c.RequireACR, RequireSigned: c.RequireSignedRequestObject, DPoPBound: c.DPoPBoundAccessTokens,
			PKCEOptional: c.AllowsNoPKCE() && !c.Public(), BackchannelLogoutURI: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
			CIBAMode: c.BackchannelTokenDeliveryMode, CIBANotifyURI: c.BackchannelClientNotificationEndpoint,
			CIBARecentLogin: c.CIBARequireRecentLogin, CIBAMFA: c.CIBARequireMFA,
			public: c.Public(), checkSecret: c.CheckSecret, Config: c,
		}
		cl.TLSKind, cl.TLSValue = c.TLSIdentity()
		return cl, nil
	}
	if cimd.LooksLikeCIMD(id) {
		doc, err := s.cimd.Get(ctx, id)
		if err != nil {
			s.log.Warn("refused client metadata document", "client_id", truncate(id, 256), "reason", err.Error())
			return nil, refusedClient("client metadata document refused: " + err.Error())
		}
		if doc.IDTokenAlg != "" && !s.keys.Enabled(doc.IDTokenAlg) {
			reason := "id_token_signed_response_alg is not enabled: " + truncate(doc.IDTokenAlg, 32)
			s.log.Warn("refused client metadata document", "client_id", truncate(id, 256), "reason", reason)
			return nil, refusedClient("client metadata document refused: " + reason)
		}
		if len(doc.IgnoredGrantTypes) > 0 {
			s.log.Debug("client metadata document lists unsupported grant types; ignored", "client_id", truncate(id, 256), "grant_types", doc.IgnoredGrantTypes)
		}
		return &client{ID: id, Name: doc.ClientName, Kind: kindCIMD, Host: doc.Host, RedirectURIs: doc.RedirectURIs, Theme: s.cfg().CIMD.Theme, SigningAlg: doc.IDTokenAlg,
			GrantTypes: defaultGrants, AuthMethods: []string{doc.AuthMethod}, JWKS: doc.JWKS, JWKSURI: doc.JWKSURI, public: doc.AuthMethod == config.AuthNone,
			BackchannelLogoutURI: doc.BackchannelLogoutURI, BackchannelLogoutSessionRequired: doc.BackchannelLogoutSessionRequired}, nil
	}
	if s.cfg().DCR.Enabled {
		d, err := s.store.DCRClient(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return nil, refusedClient("not a configured client, and no registered client has this ID (unused registrations are removed after a while)")
		}
		if err != nil {
			return nil, refusedClient("reading the registered client failed: " + err.Error())
		}
		var meta dcrMetadata
		if err := json.Unmarshal(d.Metadata, &meta); err != nil {
			return nil, refusedClient("the registered client's metadata is unreadable")
		}
		if meta.TokenEndpointAuthMethod == "" {
			meta.TokenEndpointAuthMethod = config.AuthNone
		}
		secretHash := d.SecretHash
		methods := []string{meta.TokenEndpointAuthMethod}
		if secretHash != "" {
			methods = []string{config.AuthSecretBasic, config.AuthSecretPost}
		}
		var set *jose.JSONWebKeySet
		if meta.TokenEndpointAuthMethod == config.AuthPrivateKeyJWT {
			if set, err = keys.ParseClientJWKS(meta.JWKS); err != nil {
				return nil, refusedClient("the registered client's keys are unreadable")
			}
		}
		return &client{
			ID: id, Name: meta.ClientName, Kind: kindDCR, RedirectURIs: meta.RedirectURIs,
			SigningAlg: meta.IDTokenAlg, GrantTypes: defaultGrants, AuthMethods: methods, JWKS: set,
			BackchannelLogoutURI: meta.BackchannelLogoutURI, BackchannelLogoutSessionRequired: meta.BackchannelLogoutSessionRequired,
			public: meta.TokenEndpointAuthMethod == config.AuthNone && secretHash == "",
			checkSecret: func(sec string) bool {
				return secretHash != "" && subtle.ConstantTimeCompare([]byte(store.Hash(sec)), []byte(secretHash)) == 1
			},
		}, nil
	}
	return nil, refusedClient("not a configured client (dynamic registration is off, and only https:// client IDs are metadata documents)")
}

func (c *client) DisplayName() string {
	if c.Name != "" {
		return c.Name
	}
	if c.Host != "" {
		return c.Host
	}
	return c.ID
}

// requiresResource: clients that aren't configured here (metadata-document and registered clients) must say
// which resource they want, so their tokens are always audience-restricted.
func (c *client) requiresResource() bool { return c.Kind != kindConfig }

// pkceOptional: the client may leave the PKCE challenge out (pkce: optional). Only
// configured confidential clients can.
func (c *client) pkceOptional() bool { return c.PKCEOptional && !c.public && c.Kind == kindConfig }

func (c *client) mayUseResource(r *config.Resource) bool {
	return len(c.Resources) == 0 || slices.Contains(c.Resources, r.URL)
}

// matchRedirect: exact string match, except that loopback http URIs may use any port
// (RFC 8252 §7.3).
func (c *client) matchRedirect(requested string) bool {
	_, ok := c.registeredRedirect(requested)
	return ok
}

// registeredRedirect returns the registered redirect URI that requested matches, for the
// response to be sent to: the registered string itself, or for a loopback URI on another
// port, the registered URI with that port. Only the port, a number, comes from the request.
func (c *client) registeredRedirect(requested string) (string, bool) {
	for _, reg := range c.RedirectURIs {
		if requested == reg {
			return reg, true
		}
	}
	for _, reg := range c.RedirectURIs {
		if u, ok := loopbackRedirect(requested, reg); ok {
			return u, true
		}
	}
	return "", false
}

func redirectMatches(requested, registered string) bool {
	if requested == registered {
		return true
	}
	_, ok := loopbackRedirect(requested, registered)
	return ok
}

// loopbackRedirect matches a loopback http redirect URI that differs from the registered one
// only in its port, and returns the registered URI with the requested port.
func loopbackRedirect(requested, registered string) (string, bool) {
	ru, err1 := url.Parse(requested)
	gu, err2 := url.Parse(registered)
	if err1 != nil || err2 != nil {
		return "", false
	}
	if ru.Scheme != "http" || gu.Scheme != "http" || !config.IsLoopbackHost(ru.Hostname()) {
		return "", false
	}
	if strings.Contains(requested, "#") || ru.User != nil {
		return "", false
	}
	if ru.Hostname() != gu.Hostname() || ru.EscapedPath() != gu.EscapedPath() || ru.RawQuery != gu.RawQuery {
		return "", false
	}
	out := *gu
	out.Host = gu.Hostname()
	if p := ru.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		out.Host = net.JoinHostPort(gu.Hostname(), strconv.Itoa(n))
	} else if strings.Contains(gu.Hostname(), ":") {
		out.Host = "[" + gu.Hostname() + "]"
	}
	return out.String(), true
}

func isLoopbackRedirect(uri string) bool {
	u, err := url.Parse(uri)
	return err == nil && u.Scheme == "http" && config.IsLoopbackHost(u.Hostname())
}

// skipsConsent: first-party configured clients, and metadata-document clients from
// trusted hosts, unless the code would go to a loopback address (any local program could
// be listening there).
func (s *Server) skipsConsent(c *client, redirectURI string) bool {
	if isLoopbackRedirect(redirectURI) {
		return false
	}
	switch c.Kind {
	case kindConfig:
		return c.FirstParty
	case kindCIMD:
		return slices.Contains(s.cfg().CIMD.ConsentSkipHosts, c.Host)
	}
	return false
}

func (s *Server) themeFor(c *client, res *config.Resource) string {
	switch {
	case c != nil && c.Theme != "":
		return c.Theme
	case res != nil && res.Theme != "":
		return res.Theme
	}
	return s.cfg().UI.Theme
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
