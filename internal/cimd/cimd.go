// Package cimd fetches and validates OAuth Client ID Metadata Documents
// (draft-ietf-oauth-client-id-metadata-document): a client_id that is an https URL
// pointing at the client's metadata.
//
// Fetching a URL supplied by a stranger is an SSRF risk, so the fetcher only contacts
// allowlisted hosts, over https on port 443, refuses redirects, caps size and time, and
// refuses to connect to any non-public IP address. The address check runs in the dialer,
// on the address actually connected to, so DNS rebinding can't get around it.
package cimd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
)

// Error is a refusal; its message is safe to log and show to admins.
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }

func refuse(format string, args ...any) error { return &Error{Reason: fmt.Sprintf(format, args...)} }

// Document is the validated subset of a metadata document Gatehouse uses.
type Document struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	ClientURI    string   `json:"client_uri,omitempty"`
	LogoURI      string   `json:"logo_uri,omitempty"`
	RedirectURIs []string `json:"redirect_uris"`
	// IDTokenAlg is id_token_signed_response_alg, if the document sets one.
	IDTokenAlg string `json:"id_token_signed_response_alg,omitempty"`
	// AuthMethod is "none" or "private_key_jwt". A private_key_jwt client publishes its
	// keys inline (JWKS) or at JWKSURI, on the client_id's own host.
	AuthMethod string              `json:"-"`
	JWKS       *jose.JSONWebKeySet `json:"-"`
	JWKSURI    string              `json:"-"`
	Host       string              `json:"-"`
}

// Cache stores fetched documents (the database, in production).
type Cache interface {
	CachedCIMD(ctx context.Context, clientID string) ([]byte, error)
	CacheCIMD(ctx context.Context, clientID string, doc []byte, ttl time.Duration) error
}

type Fetcher struct {
	cfg      *config.CIMD
	cache    Cache
	client   *http.Client
	mu       sync.Mutex
	negative map[string]negativeEntry
	inflight map[string]*inflight
}

type negativeEntry struct {
	until  time.Time
	reason string
}

// LooksLikeCIMD reports whether a client_id should be treated as a metadata document URL.
func LooksLikeCIMD(clientID string) bool { return strings.HasPrefix(clientID, "https://") }

// New builds a fetcher. transport may be nil for the real, address-guarded transport.
func New(cfg *config.CIMD, cache Cache, transport http.RoundTripper) *Fetcher {
	if transport == nil {
		transport = GuardedTransport(cfg.Timeout.D())
	}
	return &Fetcher{
		cfg:   cfg,
		cache: cache,
		client: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout.D(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		negative: map[string]negativeEntry{},
		inflight: map[string]*inflight{},
	}
}

// GuardedTransport is an HTTPS-only transport whose dialer refuses non-public addresses.
func GuardedTransport(timeout time.Duration) *http.Transport {
	dialer := &net.Dialer{Timeout: timeout, Control: GuardAddress}
	return &http.Transport{
		Proxy:                 nil, // never via a proxy from the environment
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

// GuardAddress is a net.Dialer Control function refusing non-public IP addresses.
func GuardAddress(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return refuse("cannot parse address %q", address)
	}
	if !IsPublic(ap.Addr()) {
		return refuse("refusing to connect to non-public address %s", ap.Addr())
	}
	return nil
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 can reach IPv4 internals
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("::/96"),          // IPv4-compatible (deprecated)
	netip.MustParsePrefix("100::/64"),       // discard
	netip.MustParsePrefix("2001::/23"),      // IETF protocol assignments, incl. Teredo 2001::/32
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),      // 6to4 embeds an IPv4 address (e.g. 127.0.0.1)
	netip.MustParsePrefix("fec0::/10"),      // site-local (deprecated)
	netip.MustParsePrefix("3fff::/20"),      // documentation
	netip.MustParsePrefix("5f00::/16"),      // SRv6 SIDs
	netip.MustParsePrefix("192.88.99.0/24"), // 6to4 relay anycast
}

// IsPublic reports whether an address is a globally routable unicast address.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// CheckURL validates the client_id URL itself and returns its host.
func (f *Fetcher) CheckURL(clientID string) (string, error) {
	if len(clientID) > 2048 {
		return "", refuse("client_id is too long")
	}
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", refuse("client_id must be an https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(clientID, "#") {
		return "", refuse("client_id must not contain userinfo, a query or a fragment")
	}
	if p := u.Port(); p != "" && p != "443" {
		return "", refuse("client_id must use the default https port")
	}
	if u.Path == "" || u.Path == "/" || strings.Contains(u.Path, "/.") || strings.Contains(u.EscapedPath(), "%2") {
		return "", refuse("client_id must have a plain path")
	}
	host := strings.ToLower(u.Hostname())
	if !slices.Contains(f.cfg.AllowedHosts, host) {
		return "", refuse("client_id host %q is not allowlisted", host)
	}
	return host, nil
}

// Get returns the validated document for a client_id, from cache or by fetching it.
func (f *Fetcher) Get(ctx context.Context, clientID string) (*Document, error) {
	if !*f.cfg.Enabled {
		return nil, refuse("client metadata documents are disabled")
	}
	// Nothing here stops when the request does: a dropped request must neither leave a
	// refusal in the negative cache nor make the next one fetch again. The HTTP client's
	// timeout bounds the fetch.
	ctx = context.WithoutCancel(ctx)
	host, err := f.CheckURL(clientID)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	if neg, ok := f.negative[clientID]; ok && time.Now().Before(neg.until) {
		f.mu.Unlock()
		return nil, refuse("%s", neg.reason)
	}
	f.mu.Unlock()

	if raw, err := f.cache.CachedCIMD(ctx, clientID); err == nil {
		return f.validate(clientID, host, raw)
	}
	// One fetch per client_id at a time; others wait and then read the cache. The entry
	// lives only while someone is fetching or waiting, so the map can't grow without bound.
	f.mu.Lock()
	fl, ok := f.inflight[clientID]
	if !ok {
		fl = &inflight{}
		f.inflight[clientID] = fl
	}
	fl.waiters++
	f.mu.Unlock()
	fl.mu.Lock()
	defer func() {
		fl.mu.Unlock()
		f.mu.Lock()
		if fl.waiters--; fl.waiters == 0 {
			delete(f.inflight, clientID)
		}
		f.mu.Unlock()
	}()
	if raw, err := f.cache.CachedCIMD(ctx, clientID); err == nil {
		return f.validate(clientID, host, raw)
	}
	// The fetch this request waited for may have failed: its refusal stands for the others.
	f.mu.Lock()
	if neg, ok := f.negative[clientID]; ok && time.Now().Before(neg.until) {
		f.mu.Unlock()
		return nil, refuse("%s", neg.reason)
	}
	f.mu.Unlock()
	raw, ttl, err := f.fetch(ctx, clientID)
	var doc *Document
	if err == nil {
		doc, err = f.validate(clientID, host, raw)
	}
	if err != nil {
		var ce *Error
		reason := err.Error()
		if !errors.As(err, &ce) {
			reason = "metadata document could not be fetched"
		}
		f.mu.Lock()
		f.negative[clientID] = negativeEntry{until: time.Now().Add(f.cfg.NegativeCache.D()), reason: reason}
		if len(f.negative) > 1000 {
			for k, v := range f.negative {
				if time.Now().After(v.until) {
					delete(f.negative, k)
				}
			}
			for k := range f.negative { // still too many: drop arbitrary entries
				if len(f.negative) <= 1000 {
					break
				}
				delete(f.negative, k)
			}
		}
		f.mu.Unlock()
		return nil, refuse("%s", reason)
	}
	if err := f.cache.CacheCIMD(ctx, clientID, raw, ttl); err != nil {
		return nil, err
	}
	return doc, nil
}

var maxAgeRe = regexp.MustCompile(`(?i)\bmax-age=(\d+)`)

func (f *Fetcher) fetch(ctx context.Context, clientID string) ([]byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, 0, refuse("invalid client_id URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "gatehouse")
	resp, err := f.client.Do(req)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return nil, 0, ce
		}
		return nil, 0, refuse("metadata document fetch failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, refuse("metadata document fetch returned HTTP %d", resp.StatusCode)
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mt != "application/json" && !strings.HasSuffix(mt, "+json") {
		return nil, 0, refuse("metadata document is not served as JSON")
	}
	if resp.ContentLength > f.cfg.MaxBytes {
		return nil, 0, refuse("metadata document is too large")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, f.cfg.MaxBytes+1))
	if err != nil {
		return nil, 0, refuse("metadata document fetch failed")
	}
	if int64(len(raw)) > f.cfg.MaxBytes {
		return nil, 0, refuse("metadata document is too large")
	}
	ttl := f.cfg.CacheMax.D()
	cc := resp.Header.Get("Cache-Control")
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") {
		ttl = 0
	} else if m := maxAgeRe.FindStringSubmatch(cc); m != nil {
		if secs, err := strconv.Atoi(m[1]); err == nil {
			ttl = time.Duration(secs) * time.Second
		}
	}
	ttl = max(f.cfg.CacheMin.D(), min(ttl, f.cfg.CacheMax.D()))
	return raw, ttl, nil
}

func (f *Fetcher) validate(clientID, host string, raw []byte) (*Document, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, refuse("metadata document is not a JSON object")
	}
	str := func(k string) (string, bool) { s, ok := doc[k].(string); return s, ok }
	if id, _ := str("client_id"); id != clientID {
		return nil, refuse("metadata document client_id does not match its URL")
	}
	name, _ := str("client_name")
	if strings.TrimSpace(name) == "" {
		return nil, refuse("metadata document has no client_name")
	}
	for _, k := range []string{"client_secret", "client_secret_expires_at"} {
		if _, ok := doc[k]; ok {
			return nil, refuse("metadata document must not contain %s", k)
		}
	}
	out := &Document{ClientID: clientID, ClientName: name, Host: host, AuthMethod: "none"}
	if m, ok := doc["token_endpoint_auth_method"]; ok && m != "none" {
		if m != "private_key_jwt" {
			return nil, refuse("token_endpoint_auth_method must be none or private_key_jwt")
		}
		if err := documentKeys(doc, host, out); err != nil {
			return nil, err
		}
	}
	if gt, ok := doc["grant_types"]; ok {
		list, ok := gt.([]any)
		if !ok || !slices.Contains(list, any("authorization_code")) {
			return nil, refuse("grant_types must include authorization_code")
		}
		for _, g := range list {
			if g != "authorization_code" && g != "refresh_token" {
				return nil, refuse("unsupported grant type %v", g)
			}
		}
	}
	if rt, ok := doc["response_types"]; ok {
		list, ok := rt.([]any)
		if !ok || len(list) != 1 || list[0] != "code" {
			return nil, refuse("response_types must be [\"code\"]")
		}
	}
	list, ok := doc["redirect_uris"].([]any)
	if !ok || len(list) == 0 {
		return nil, refuse("metadata document has no redirect_uris")
	}
	if v, ok := doc["id_token_signed_response_alg"]; ok {
		alg, _ := v.(string)
		if alg == "" || strings.HasPrefix(alg, "HS") || strings.EqualFold(alg, "none") {
			return nil, refuse("id_token_signed_response_alg must be an asymmetric algorithm")
		}
		out.IDTokenAlg = alg
	}
	allowed := append([]string{host}, f.cfg.RedirectHosts...)
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, refuse("redirect_uris must be strings")
		}
		u, err := url.Parse(s)
		if err != nil || u.Fragment != "" || strings.Contains(s, "#") {
			return nil, refuse("invalid redirect URI")
		}
		switch {
		case u.Scheme == "http" && config.IsLoopbackHost(u.Hostname()):
			if !*f.cfg.AllowLoopbackRedirect {
				return nil, refuse("loopback redirect URIs are not allowed")
			}
		case u.Scheme == "https" && slices.Contains(allowed, strings.ToLower(u.Hostname())):
		default:
			return nil, refuse("redirect URI host %q is not allowed for this client", u.Hostname())
		}
		out.RedirectURIs = append(out.RedirectURIs, s)
	}
	if v, ok := str("client_uri"); ok && strings.HasPrefix(v, "https://") {
		out.ClientURI = v
	}
	if v, ok := str("logo_uri"); ok && strings.HasPrefix(v, "https://") {
		out.LogoURI = v
	}
	return out, nil
}

// documentKeys reads the keys of a private_key_jwt client: an inline jwks, or a jwks_uri on
// the client_id's own host (which is allowlisted), over https on the default port.
func documentKeys(doc map[string]any, host string, out *Document) error {
	out.AuthMethod = "private_key_jwt"
	rawKeys, hasKeys := doc["jwks"]
	uri, hasURI := doc["jwks_uri"]
	switch {
	case hasKeys == hasURI:
		return refuse("a private_key_jwt client needs jwks or jwks_uri (one of them)")
	case hasKeys:
		raw, err := json.Marshal(rawKeys)
		if err != nil {
			return refuse("invalid jwks")
		}
		set, err := keys.ParseClientJWKS(raw)
		if err != nil {
			return refuse("jwks: %s", err.Error())
		}
		out.JWKS = set
	default:
		s, _ := uri.(string)
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || strings.Contains(s, "#") ||
			(u.Port() != "" && u.Port() != "443") || !strings.EqualFold(u.Hostname(), host) {
			return refuse("jwks_uri must be an https URL on the client_id's host")
		}
		out.JWKSURI = s
	}
	return nil
}

type inflight struct {
	mu      sync.Mutex
	waiters int // guarded by Fetcher.mu
}
