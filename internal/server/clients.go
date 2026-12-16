package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/Imposter/gatehouse/internal/cimd"
	"github.com/Imposter/gatehouse/internal/config"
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
	Theme                  string
	SigningAlg             string // for ID tokens, and access tokens without a resource; "" = default
	public                 bool
	checkSecret            func(string) bool
}

var errUnknownClient = errors.New("unknown client")

func (s *Server) resolveClient(ctx context.Context, id string) (*client, error) {
	if id == "" {
		return nil, errUnknownClient
	}
	if c := s.cfg.Client(id); c != nil {
		return &client{
			ID: c.ID, Name: c.Name, Kind: kindConfig,
			RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
			ExtraScopes: c.Scopes, Resources: c.Resources, Access: c.Access,
			FirstParty: c.FirstParty, Theme: c.Theme, SigningAlg: c.SigningAlg,
			public: c.Public(), checkSecret: c.CheckSecret,
		}, nil
	}
	if cimd.LooksLikeCIMD(id) {
		doc, err := s.cimd.Get(ctx, id)
		if err != nil {
			s.log.Warn("refused client metadata document", "client_id", truncate(id, 256), "reason", err.Error())
			return nil, errUnknownClient
		}
		if doc.IDTokenAlg != "" && !s.keys.Enabled(doc.IDTokenAlg) {
			s.log.Warn("refused client metadata document", "client_id", id, "reason", "id_token_signed_response_alg is not enabled: "+doc.IDTokenAlg)
			return nil, errUnknownClient
		}
		return &client{ID: id, Name: doc.ClientName, Kind: kindCIMD, Host: doc.Host, RedirectURIs: doc.RedirectURIs, Theme: s.cfg.CIMD.Theme, SigningAlg: doc.IDTokenAlg, public: true}, nil
	}
	if s.cfg.DCR.Enabled {
		d, err := s.store.DCRClient(ctx, id)
		if err != nil {
			return nil, errUnknownClient
		}
		var meta dcrMetadata
		if err := json.Unmarshal(d.Metadata, &meta); err != nil {
			return nil, errUnknownClient
		}
		secretHash := d.SecretHash
		return &client{
			ID: id, Name: meta.ClientName, Kind: kindDCR, RedirectURIs: meta.RedirectURIs,
			SigningAlg: meta.IDTokenAlg, public: secretHash == "",
			checkSecret: func(sec string) bool {
				return secretHash != "" && subtle.ConstantTimeCompare([]byte(store.Hash(sec)), []byte(secretHash)) == 1
			},
		}, nil
	}
	return nil, errUnknownClient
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

func (c *client) mayUseResource(r *config.Resource) bool {
	return len(c.Resources) == 0 || slices.Contains(c.Resources, r.URL)
}

// matchRedirect: exact string match, except that loopback http URIs may use any port
// (RFC 8252 §7.3). It returns the URI as the client sent it.
func (c *client) matchRedirect(requested string) bool {
	for _, reg := range c.RedirectURIs {
		if redirectMatches(requested, reg) {
			return true
		}
	}
	return false
}

func redirectMatches(requested, registered string) bool {
	if requested == registered {
		return true
	}
	ru, err1 := url.Parse(requested)
	gu, err2 := url.Parse(registered)
	if err1 != nil || err2 != nil {
		return false
	}
	if ru.Scheme != "http" || gu.Scheme != "http" || !config.IsLoopbackHost(ru.Hostname()) {
		return false
	}
	if strings.Contains(requested, "#") || ru.User != nil {
		return false
	}
	return ru.Hostname() == gu.Hostname() && ru.EscapedPath() == gu.EscapedPath() && ru.RawQuery == gu.RawQuery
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
		return slices.Contains(s.cfg.CIMD.ConsentSkipHosts, c.Host)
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
	return s.cfg.UI.Theme
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
