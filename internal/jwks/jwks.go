// Package jwks fetches and caches the public keys clients publish at a jwks_uri, for
// private_key_jwt and self-signed certificate authentication.
//
// The fetch is made in the style of the client metadata document fetcher: https only, no
// redirects, a size and time limit, and (with the default transport) no connection to a
// non-public IP address, checked in the dialer so DNS rebinding can't get around it. Keys
// are cached in memory; an unknown key ID refetches the set, at most every 30 seconds per URL,
// so a client can rotate its keys without waiting for the cache.
package jwks

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Imposter/gatehouse/internal/cimd"
	"github.com/Imposter/gatehouse/internal/keys"
)

const (
	maxBytes   = 64 << 10
	timeout    = 5 * time.Second
	cacheMin   = 5 * time.Minute
	cacheMax   = time.Hour
	staleMax   = 24 * time.Hour // a set this old is still used while fetches fail
	refetchMin = 30 * time.Second
	maxEntries = 1000
)

// Fetcher fetches key sets. It is safe for concurrent use.
type Fetcher struct {
	client *http.Client
	mu     sync.Mutex
	sets   map[string]*entry
}

type entry struct {
	mu        sync.Mutex // held while fetching
	set       *jose.JSONWebKeySet
	fetchedAt time.Time
	expires   time.Time
	attemptAt time.Time
	err       error
}

// GuardedTransport is the address-guarded transport New uses by default.
func GuardedTransport() http.RoundTripper { return cimd.GuardedTransport(timeout) }

// New builds a fetcher. transport may be nil for the address-guarded transport.
func New(transport http.RoundTripper) *Fetcher {
	if transport == nil {
		transport = cimd.GuardedTransport(timeout)
	}
	return &Fetcher{
		client: &http.Client{
			Transport:     transport,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sets: map[string]*entry{},
	}
}

// Get returns the key set at uri. When has is set and the cached set doesn't have what it
// looks for (a key ID, say), the set is fetched again, unless that was tried in the last 30
// seconds.
func (f *Fetcher) Get(ctx context.Context, uri string, has func(*jose.JSONWebKeySet) bool) (*jose.JSONWebKeySet, error) {
	// The fetch is shared by every caller of this URL: it must not end with one of them.
	ctx = context.WithoutCancel(ctx)
	f.mu.Lock()
	e, ok := f.sets[uri]
	if !ok {
		if len(f.sets) >= maxEntries {
			f.evict()
		}
		e = &entry{}
		f.sets[uri] = e
	}
	f.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	fresh := e.set != nil && now.Before(e.expires) && (has == nil || has(e.set))
	if fresh || now.Sub(e.attemptAt) < refetchMin {
		return e.usable(now)
	}
	e.attemptAt = now
	set, ttl, err := f.fetch(ctx, uri)
	if err != nil {
		e.err = err
		return e.usable(now)
	}
	e.set, e.fetchedAt, e.expires, e.err = set, now, now.Add(ttl), nil
	return set, nil
}

// usable is the cached set, if it isn't too old, or the last error.
func (e *entry) usable(now time.Time) (*jose.JSONWebKeySet, error) {
	if e.set != nil && now.Sub(e.fetchedAt) < staleMax {
		return e.set, nil
	}
	if e.err != nil {
		return nil, e.err
	}
	return nil, errors.New("jwks_uri could not be fetched")
}

// evict drops entries that are past use, or arbitrary ones if that isn't enough. f.mu is held.
func (f *Fetcher) evict() {
	now := time.Now()
	for k, e := range f.sets {
		if e.mu.TryLock() {
			old := now.Sub(e.attemptAt) > staleMax
			e.mu.Unlock()
			if old {
				delete(f.sets, k)
			}
		}
	}
	for k := range f.sets {
		if len(f.sets) < maxEntries {
			break
		}
		delete(f.sets, k)
	}
}

var maxAgeRe = regexp.MustCompile(`(?i)\bmax-age=(\d+)`)

func (f *Fetcher) fetch(ctx context.Context, uri string) (*jose.JSONWebKeySet, time.Duration, error) {
	if !strings.HasPrefix(uri, "https://") {
		return nil, 0, errors.New("jwks_uri must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, 0, errors.New("invalid jwks_uri")
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	req.Header.Set("User-Agent", "gatehouse")
	resp, err := f.client.Do(req)
	if err != nil {
		var ce *cimd.Error
		if errors.As(err, &ce) {
			return nil, 0, ce
		}
		return nil, 0, errors.New("jwks_uri fetch failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, errors.New("jwks_uri fetch returned HTTP " + strconv.Itoa(resp.StatusCode))
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mt != "application/json" && !strings.HasSuffix(mt, "+json") {
		return nil, 0, errors.New("jwks_uri is not served as JSON")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, 0, errors.New("jwks_uri fetch failed")
	}
	if len(raw) > maxBytes {
		return nil, 0, errors.New("jwks_uri document is too large")
	}
	set, err := keys.ParseClientJWKS(raw)
	if err != nil {
		return nil, 0, errors.New("jwks_uri: " + err.Error())
	}
	ttl := cacheMax
	cc := resp.Header.Get("Cache-Control")
	if m := maxAgeRe.FindStringSubmatch(cc); m != nil {
		if secs, err := strconv.Atoi(m[1]); err == nil {
			ttl = time.Duration(secs) * time.Second
		}
	}
	return set, max(cacheMin, min(ttl, cacheMax)), nil
}
