// Package verifier checks Gatehouse access tokens in a Go resource server (an API or an
// API). It verifies the signature (any asymmetric JOSE algorithm Gatehouse signs
// with: ES256/384/512, EdDSA, RS256/384/512, PS256/384/512) against the issuer's JWKS, the at+jwt type,
// the exact issuer, an exact audience match, and the time claims; and it serves the RFC
// 9728 protected resource metadata clients use to find the authorization server. Tokens
// bound to a TLS client certificate (RFC 8705) or a DPoP key (RFC 9449) are accepted only
// with that certificate or a valid DPoP proof.
//
//	v, err := verifier.New(verifier.Config{
//		Issuer:   "https://auth.example.com",
//		Audience: "https://api.example.com/notes",
//	})
//	mux.Handle("/.well-known/oauth-protected-resource/notes", v.MetadataHandler())
//	mux.Handle("/notes/", v.Middleware(notesHandler))
package verifier

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/dpop"
)

// Claims are the claims of a Gatehouse access token.
type Claims struct {
	Issuer    string           `json:"iss"`
	Subject   string           `json:"sub"` // Gatehouse's stable user ID; the client_id for a client's own token
	Audience  jwt.Audience     `json:"aud"`
	ClientID  string           `json:"client_id"`
	Scope     string           `json:"scope"`
	IssuedAt  *jwt.NumericDate `json:"iat"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	Expiry    *jwt.NumericDate `json:"exp"`
	ID        string           `json:"jti"`
	AuthTime  int64            `json:"auth_time"`
	// ACR is the authentication context class the user's sign-in reached (the server's
	// acr.levels), or "".
	ACR string `json:"acr,omitempty"`
	// AMR lists how the user signed in for the grant (RFC 8176), also in refreshed tokens.
	// Tokens of grants made before Gatehouse put amr in access tokens have none.
	AMR           []string `json:"amr,omitempty"`
	GrantID       string   `json:"grant_id"` // every token issued for a user has one
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified,omitempty"`
	Roles         []string `json:"roles,omitempty"`
	// Confirmation binds the token to a TLS client certificate (RFC 8705).
	Confirmation *Confirmation `json:"cnf,omitempty"`
	// Actor is set on a token from a token exchange (RFC 8693) in which a client acts for
	// the user: who acts now, and in its own Actor who acted before it.
	Actor *Actor `json:"act,omitempty"`
}

// Actor is the act claim of RFC 8693 §4.1.
type Actor struct {
	Subject string `json:"sub"`
	Actor   *Actor `json:"act,omitempty"`
}

// Confirmation is the cnf claim of a sender-constrained token: bound to a TLS client
// certificate (RFC 8705), a DPoP key (RFC 9449), or both.
type Confirmation struct {
	X5tS256 string `json:"x5t#S256,omitempty"`
	JKT     string `json:"jkt,omitempty"` // the SHA-256 thumbprint of the DPoP key
}

// DPoPKey is the thumbprint of the DPoP key the token is bound to, or "".
func (c *Claims) DPoPKey() string {
	if c.Confirmation == nil {
		return ""
	}
	return c.Confirmation.JKT
}

// IsClient reports a token a client got for itself with the client credentials grant: it
// has no user, and its Subject is the client_id.
func (c *Claims) IsClient() bool { return c.GrantID == "" && c.Subject == c.ClientID }

// BoundTo reports whether the token may be used with this client certificate: it is not
// bound to one, or it is bound to this one.
func (c *Claims) BoundTo(cert *x509.Certificate) bool {
	if c.Confirmation == nil || c.Confirmation.X5tS256 == "" {
		return true
	}
	if cert == nil {
		return false
	}
	sum := sha256.Sum256(cert.Raw)
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(c.Confirmation.X5tS256)) == 1
}

// Scopes returns the granted scopes.
func (c *Claims) Scopes() []string { return strings.Fields(c.Scope) }

// HasScope reports whether scope was granted.
func (c *Claims) HasScope(scope string) bool { return slices.Contains(c.Scopes(), scope) }

// HasRole reports whether the user has role.
func (c *Claims) HasRole(role string) bool { return slices.Contains(c.Roles, role) }

// SecondFactor reports whether the grant's sign-in used more than a password: amr has mfa,
// otp, hwk, swk or sc. A token without amr reports false.
func (c *Claims) SecondFactor() bool {
	return slices.ContainsFunc(c.AMR, func(m string) bool {
		return slices.Contains([]string{"mfa", "otp", "hwk", "swk", "sc"}, m)
	})
}

type Config struct {
	// Issuer is Gatehouse's issuer URL, exactly as in its discovery document.
	Issuer string
	// Audience is this resource's URL, exactly as configured in Gatehouse's resources list
	// (for example https://api.example.com/notes).
	Audience string
	// JWKSURL defaults to Issuer + "/jwks.json".
	JWKSURL string
	// ResourceName and ScopesSupported go into the protected resource metadata.
	ResourceName    string
	ScopesSupported []string
	// Algorithms accepted; default all asymmetric JOSE algorithms. HS* and none are
	// never accepted.
	Algorithms []jose.SignatureAlgorithm
	// Leeway for exp and nbf; default 30s.
	Leeway     time.Duration
	HTTPClient *http.Client
	// AcceptClientTokens accepts tokens that clients get for themselves (the client
	// credentials grant), which have no user. Off by default, so code that takes Subject
	// for a user ID never sees a client ID there.
	AcceptClientTokens bool
	// ClientCertificate returns the request's TLS client certificate, which tokens bound to
	// a certificate (RFC 8705) must come with. Default: the certificate of r.TLS. Behind a
	// TLS proxy, read it from the header the proxy sets.
	ClientCertificate func(r *http.Request) *x509.Certificate
	// RequireDPoP accepts only DPoP-bound tokens (RFC 9449). Without it, bearer tokens are
	// accepted too, and DPoP-bound ones only with the DPoP scheme and a valid proof.
	RequireDPoP bool
	// RequestURL returns the URL the client called, which a DPoP proof's htu must match.
	// Default: https (http for a request without TLS), r.Host and r.URL.Path. Behind a
	// proxy, return the public URL instead.
	RequestURL func(r *http.Request) string
	// DPoPReplay remembers the proofs already used. Default: an in-memory cache, which is
	// right for one instance; with several, share one so a proof can't be replayed on another.
	DPoPReplay ReplayCache
	// DPoPProofMaxAge is how old a proof's iat may be; default 5 minutes.
	DPoPProofMaxAge time.Duration
}

// ReplayCache remembers used DPoP proofs. Use reports whether the proof (identified by its
// key's thumbprint and its jti) is new, and records it until the given time.
type ReplayCache interface {
	Use(jkt, jti string, until time.Time) bool
}

type Verifier struct {
	cfg       Config
	mu        sync.Mutex
	keys      jose.JSONWebKeySet
	fetchedAt time.Time     // last successful fetch
	attemptAt time.Time     // last fetch attempt, successful or not
	fetching  chan struct{} // closed when the fetch in progress ends
	fetchErr  error         // how the last fetch ended
}

var (
	ErrMissing = errors.New("no bearer token")
	ErrInvalid = errors.New("invalid token")
	// ErrDPoP is a DPoP proof that is missing, invalid or already used.
	ErrDPoP = errors.New("invalid DPoP proof")
)

func New(cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, errors.New("verifier: Issuer and Audience are required")
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = strings.TrimSuffix(cfg.Issuer, "/") + "/jwks.json"
	}
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
			jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512}
	}
	for _, a := range cfg.Algorithms {
		if strings.HasPrefix(string(a), "HS") || a == "none" {
			return nil, errors.New("verifier: only asymmetric algorithms can be accepted")
		}
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.DPoPProofMaxAge == 0 {
		cfg.DPoPProofMaxAge = dpop.DefaultMaxAge
	}
	if cfg.DPoPReplay == nil {
		cfg.DPoPReplay = NewMemoryReplayCache(100_000)
	}
	return &Verifier{cfg: cfg}, nil
}

// key returns the public key for kid, refetching the JWKS when the kid is unknown (at most
// one fetch at a time, and at most every 30 seconds even when fetches fail), so key
// rotation needs no restart and a slow or down issuer can't pile up requests. Cached keys
// keep working while a fetch fails.
func (v *Verifier) key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	for {
		v.mu.Lock()
		if ks := v.keys.Key(kid); len(ks) > 0 && time.Since(v.fetchedAt) < 24*time.Hour {
			v.mu.Unlock()
			return &ks[0], nil
		}
		if v.fetching != nil { // someone else is fetching: wait for it, then look again
			done := v.fetching
			v.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if time.Since(v.attemptAt) < 30*time.Second {
			ks := v.keys.Key(kid)
			v.mu.Unlock()
			if len(ks) > 0 {
				return &ks[0], nil
			}
			return nil, ErrInvalid
		}
		// Fetch on behalf of everyone, apart from this request: a caller that goes away
		// mustn't fail the fetch (which would then hold off fetching for 30 s). The HTTP
		// client's timeout bounds it.
		done := make(chan struct{})
		v.fetching, v.attemptAt = done, time.Now()
		v.mu.Unlock()
		go func() {
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second) // even with a client that has no timeout
			set, err := v.fetch(fctx)
			cancel()
			v.mu.Lock()
			if err == nil {
				v.keys, v.fetchedAt = set, time.Now()
			}
			v.fetching, v.fetchErr = nil, err
			close(done)
			v.mu.Unlock()
		}()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		v.mu.Lock()
		ks, err := v.keys.Key(kid), v.fetchErr
		v.mu.Unlock()
		if len(ks) > 0 {
			return &ks[0], nil
		}
		if err != nil {
			return nil, err
		}
		return nil, ErrInvalid
	}
}

func (v *Verifier) fetch(ctx context.Context) (jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return set, err
	}
	res, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return set, fmt.Errorf("verifier: fetch JWKS: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return set, fmt.Errorf("verifier: fetch JWKS: status %d", res.StatusCode)
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, res.Body, 1<<20)).Decode(&set); err != nil {
		return set, fmt.Errorf("verifier: decode JWKS: %w", err)
	}
	return set, nil
}

// Verify checks a raw access token and returns its claims. A token bound to a client
// certificate or a DPoP key (Claims.Confirmation) is only good with that certificate or a
// proof of that key: Middleware and VerifyRequest check both, and callers of Verify check
// Claims.BoundTo and CheckDPoP themselves.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	// A request that has already gone away gets its error every time, not only when it
	// loses the race with a key fetch.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tok, err := jwt.ParseSigned(raw, v.cfg.Algorithms)
	if err != nil || len(tok.Headers) != 1 {
		return nil, ErrInvalid
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, "at+jwt") && !strings.EqualFold(typ, "application/at+jwt") {
		return nil, ErrInvalid // an ID token or anything else is not an access token
	}
	key, err := v.key(ctx, h.KeyID)
	if err != nil {
		return nil, err
	}
	if key.Algorithm != "" && key.Algorithm != h.Algorithm {
		return nil, ErrInvalid // a key is only ever valid for the algorithm it is published with
	}
	var c Claims
	var std jwt.Claims
	if err := tok.Claims(key.Key, &c, &std); err != nil {
		return nil, ErrInvalid
	}
	// Exact issuer, exact audience: a token minted for another resource is refused.
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: v.cfg.Issuer, AnyAudience: jwt.Audience{v.cfg.Audience}, Time: time.Now()}, v.cfg.Leeway); err != nil {
		return nil, ErrInvalid
	}
	if std.Expiry == nil || c.Subject == "" {
		return nil, ErrInvalid
	}
	if c.IsClient() && !v.cfg.AcceptClientTokens {
		return nil, ErrInvalid
	}
	return &c, nil
}

type ctxKey struct{}

// FromContext returns the claims Middleware put in the request context.
func FromContext(ctx context.Context) *Claims {
	c, _ := ctx.Value(ctxKey{}).(*Claims)
	return c
}

// MetadataURL is where MetadataHandler should be mounted: the RFC 9728 well-known URL
// for the audience (path inserted after the host).
func (v *Verifier) MetadataURL() string {
	u, err := url.Parse(v.cfg.Audience)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.Path, "/")
}

// resourceMetadata is the protected resource metadata (RFC 9728).
type resourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name"`
	ScopesSupported        []string `json:"scopes_supported"`
	DPoPSigningAlgs        []string `json:"dpop_signing_alg_values_supported"`
	DPoPBoundRequired      bool     `json:"dpop_bound_access_tokens_required"`
}

// MetadataHandler serves the protected resource metadata (RFC 9728).
func (v *Verifier) MetadataHandler() http.Handler {
	body, _ := json.Marshal(resourceMetadata{
		Resource:               v.cfg.Audience,
		AuthorizationServers:   []string{v.cfg.Issuer},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           v.cfg.ResourceName,
		ScopesSupported:        v.cfg.ScopesSupported,
		DPoPSigningAlgs:        v.algNames(),
		DPoPBoundRequired:      v.cfg.RequireDPoP,
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Write(body)
	})
}

func (v *Verifier) algNames() []string {
	out := make([]string, len(v.cfg.Algorithms))
	for i, a := range v.cfg.Algorithms {
		out[i] = string(a)
	}
	return out
}

// Middleware requires a valid access token, and optionally the given scopes: a bearer
// token, or a DPoP-bound one with a valid proof. Failures get 401 (or 403 for missing
// scopes) with WWW-Authenticate headers that point clients at the protected resource
// metadata.
func (v *Verifier) Middleware(next http.Handler, requiredScopes ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := v.VerifyRequest(r)
		switch {
		case errors.Is(err, ErrMissing):
			v.challenge(w, http.StatusUnauthorized, "", "")
			return
		case errors.Is(err, ErrDPoP):
			v.challenge(w, http.StatusUnauthorized, "invalid_dpop_proof", "")
			return
		case err != nil:
			v.challenge(w, http.StatusUnauthorized, "invalid_token", "")
			return
		}
		for _, s := range requiredScopes {
			if !c.HasScope(s) {
				v.challenge(w, http.StatusForbidden, "insufficient_scope", strings.Join(requiredScopes, " "))
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c)))
	})
}

// VerifyRequest checks the access token of a request: the Authorization header's Bearer or
// DPoP token, its certificate binding (RFC 8705) and its DPoP proof (RFC 9449).
func (v *Verifier) VerifyRequest(r *http.Request) (*Claims, error) {
	scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	isDPoP := strings.EqualFold(scheme, "DPoP")
	if (!isDPoP && !strings.EqualFold(scheme, "Bearer")) || raw == "" {
		return nil, ErrMissing
	}
	c, err := v.Verify(r.Context(), raw)
	if err != nil {
		return nil, err
	}
	if !c.BoundTo(v.clientCert(r)) {
		return nil, ErrInvalid
	}
	// A DPoP-bound token comes with the DPoP scheme (never as a bearer token), and an
	// unbound one as a bearer token.
	if c.DPoPKey() == "" {
		if isDPoP || v.cfg.RequireDPoP {
			return nil, ErrInvalid
		}
		return c, nil
	}
	if !isDPoP {
		return nil, ErrInvalid
	}
	if err := v.CheckDPoP(r, raw, c); err != nil {
		return nil, err
	}
	return c, nil
}

// CheckDPoP checks the request's DPoP proof for a DPoP-bound token (already verified, with
// claims c): one proof, signed by the token's key, for this method and URL, recent, with
// the token's hash (ath), and not seen before. It returns an error wrapping ErrDPoP.
func (v *Verifier) CheckDPoP(r *http.Request, token string, c *Claims) error {
	vals := r.Header.Values(dpop.HeaderName)
	if len(vals) != 1 || c.DPoPKey() == "" {
		return ErrDPoP
	}
	p, err := dpop.Check(vals[0], dpop.Options{
		Method: r.Method, URL: v.requestURL(r), AccessToken: token, MaxAge: v.cfg.DPoPProofMaxAge, Algorithms: v.cfg.Algorithms,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDPoP, err)
	}
	if subtle.ConstantTimeCompare([]byte(p.JKT), []byte(c.DPoPKey())) != 1 {
		return fmt.Errorf("%w: signed with another key than the token's", ErrDPoP)
	}
	if !v.cfg.DPoPReplay.Use(p.JKT, p.JTI, p.IssuedAt.Add(v.cfg.DPoPProofMaxAge+time.Minute)) {
		return fmt.Errorf("%w: already used", ErrDPoP)
	}
	return nil
}

func (v *Verifier) requestURL(r *http.Request) string {
	if v.cfg.RequestURL != nil {
		return v.cfg.RequestURL(r)
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host + r.URL.EscapedPath()
}

// memoryReplay is an in-memory ReplayCache.
type memoryReplay struct {
	mu   sync.Mutex
	max  int
	seen map[string]time.Time
}

// NewMemoryReplayCache returns a ReplayCache in memory holding at most max proofs. When it
// is full of proofs that haven't expired, it refuses new ones rather than forget old ones.
func NewMemoryReplayCache(max int) ReplayCache {
	return &memoryReplay{max: max, seen: map[string]time.Time{}}
}

func (m *memoryReplay) Use(jkt, jti string, until time.Time) bool {
	key := jkt + "\x00" + jti
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if exp, ok := m.seen[key]; ok && exp.After(now) {
		return false
	}
	if len(m.seen) >= m.max {
		for k, exp := range m.seen {
			if !exp.After(now) {
				delete(m.seen, k)
			}
		}
		if len(m.seen) >= m.max {
			return false
		}
	}
	m.seen[key] = until
	return true
}

func (v *Verifier) clientCert(r *http.Request) *x509.Certificate {
	if v.cfg.ClientCertificate != nil {
		return v.cfg.ClientCertificate(r)
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0]
	}
	return nil
}

func (v *Verifier) challenge(w http.ResponseWriter, status int, code, scope string, extra ...string) {
	parts := []string{fmt.Sprintf("resource_metadata=%q", v.MetadataURL())}
	if code != "" {
		parts = append(parts, fmt.Sprintf("error=%q", code))
	}
	if scope != "" {
		parts = append(parts, fmt.Sprintf("scope=%q", scope))
	}
	parts = append(parts, extra...)
	if !v.cfg.RequireDPoP && code != "invalid_dpop_proof" {
		w.Header().Add("WWW-Authenticate", "Bearer "+strings.Join(parts, ", "))
	}
	w.Header().Add("WWW-Authenticate", "DPoP "+strings.Join(append(parts, fmt.Sprintf("algs=%q", strings.Join(v.algNames(), " "))), ", "))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if code == "" {
		code = "unauthorized"
	}
	fmt.Fprintf(w, `{"error":%q}`+"\n", code)
}

// ---- step-up (RFC 9470) -------------------------------------------------------------------

// StepUp is what a resource needs of the user's sign-in (RFC 9470): one of ACRValues (any;
// none: no level needed) and, with MaxAge > 0, a sign-in at most that long ago. Levels are
// compared by name: list every level that is good enough, strongest first.
type StepUp struct {
	ACRValues []string
	MaxAge    time.Duration
}

// HasACR reports whether the token's sign-in reached one of the levels.
func (c *Claims) HasACR(values ...string) bool { return slices.Contains(values, c.ACR) }

// AuthenticatedWithin reports whether the user signed in at most d ago (by auth_time). A
// client's own token, with no sign-in, never is.
func (c *Claims) AuthenticatedWithin(d time.Duration) bool {
	if c.AuthTime == 0 {
		return false
	}
	return time.Since(time.Unix(c.AuthTime, 0)) <= d
}

// Satisfies reports whether the token meets the requirement.
func (c *Claims) Satisfies(s StepUp) bool {
	if len(s.ACRValues) > 0 && !c.HasACR(s.ACRValues...) {
		return false
	}
	return s.MaxAge <= 0 || c.AuthenticatedWithin(s.MaxAge)
}

// InsufficientUserAuthentication answers 401 with error="insufficient_user_authentication"
// and the acr_values and max_age the client should ask for when it sends the user to sign
// in again (RFC 9470 §3).
func (v *Verifier) InsufficientUserAuthentication(w http.ResponseWriter, s StepUp) {
	var extra []string
	if len(s.ACRValues) > 0 {
		extra = append(extra, fmt.Sprintf("acr_values=%q", strings.Join(s.ACRValues, " ")))
	}
	if s.MaxAge > 0 {
		extra = append(extra, fmt.Sprintf("max_age=%d", int64(s.MaxAge.Seconds())))
	}
	v.challenge(w, http.StatusUnauthorized, "insufficient_user_authentication", "", extra...)
}

// RequireStepUp wraps a handler behind Middleware (or anything that verified the token) and
// refuses tokens whose sign-in doesn't meet s with InsufficientUserAuthentication.
func (v *Verifier) RequireStepUp(next http.Handler, s StepUp) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := FromContext(r.Context())
		if c == nil {
			v.challenge(w, http.StatusUnauthorized, "", "")
			return
		}
		if !c.Satisfies(s) {
			v.InsufficientUserAuthentication(w, s)
			return
		}
		next.ServeHTTP(w, r)
	})
}
