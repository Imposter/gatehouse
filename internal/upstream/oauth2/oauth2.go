// Package oauth2 signs people in at a plain OAuth 2.0 provider (type: oauth2): no discovery
// and no ID token. The access token from the code exchange reads the user info endpoint, and
// the configured claim mapping picks the profile out of it.
package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/oauth2"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/upstream"
)

const (
	// maxUserinfo bounds a user info (or emails) response.
	maxUserinfo  = 1 << 20
	maxRedirects = 5
)

// Provider is a plain OAuth 2.0 provider.
type Provider struct {
	cfg   *config.Upstream
	oauth oauth2.Config
	http  *http.Client
}

// New is the provider for an upstream of type oauth2.
func New(uc *config.Upstream, redirectURL string, client *http.Client) *Provider {
	style := oauth2.AuthStyleInHeader
	if uc.TokenEndpointAuthMethod != "client_secret_basic" {
		style = oauth2.AuthStyleInParams // client_secret_post, or none: client_id only
	}
	// The endpoints are https (config checks that), and a redirect must not take the code,
	// the client secret or the access token anywhere that isn't.
	hc := *client
	next := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" && !config.IsLoopbackHost(req.URL.Hostname()) {
			return errors.New("redirected away from https")
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= maxRedirects {
			return errors.New("too many redirects")
		}
		return nil
	}
	return &Provider{
		cfg: uc,
		oauth: oauth2.Config{
			ClientID:     uc.ClientID,
			ClientSecret: uc.ClientSecret,
			Endpoint:     oauth2.Endpoint{AuthURL: uc.AuthorizationEndpoint, TokenURL: uc.TokenEndpoint, AuthStyle: style},
			RedirectURL:  redirectURL,
			Scopes:       uc.Scopes,
		},
		http: &hc,
	}
}

// LoginURL implements upstream.Provider. There is no ID token, so no nonce, and no prompt or
// max_age: they are OpenID Connect parameters a plain OAuth 2.0 provider doesn't define.
func (p *Provider) LoginURL(r upstream.Request) string {
	var opts []oauth2.AuthCodeOption
	if p.cfg.UsePKCE() {
		opts = append(opts, oauth2.S256ChallengeOption(r.Verifier))
	}
	return p.oauth.AuthCodeURL(r.State, opts...)
}

// Identify implements upstream.Provider.
func (p *Provider) Identify(ctx context.Context, a upstream.Answer, r upstream.Request) (*upstream.Identity, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.http)
	var opts []oauth2.AuthCodeOption
	if p.cfg.UsePKCE() {
		opts = append(opts, oauth2.VerifierOption(r.Verifier))
	}
	tok, err := p.oauth.Exchange(ctx, a.Code, opts...)
	if err != nil {
		return nil, &upstream.Refusal{Reason: "the code exchange failed", Err: err}
	}
	id, err := p.userinfo(ctx, tok)
	if err != nil {
		return nil, &upstream.Refusal{Reason: "the user info was rejected", Err: err}
	}
	return id, nil
}

// userinfo reads who signed in.
func (p *Provider) userinfo(ctx context.Context, tok *oauth2.Token) (*upstream.Identity, error) {
	if tok.AccessToken == "" || (tok.TokenType != "" && !strings.EqualFold(tok.TokenType, "bearer")) {
		return nil, fmt.Errorf("token response: want a bearer access token, got type %q", tok.TokenType)
	}
	var info userinfoDoc
	if err := get(ctx, p.http, p.cfg.UserinfoEndpoint, tok.AccessToken, &info.v); err != nil {
		return nil, err
	}
	m := &p.cfg.Claims
	sub, ok := info.id(m.Subject)
	if !ok {
		return nil, fmt.Errorf("no usable %q (the account ID)", m.Subject)
	}
	id := &upstream.Identity{Subject: sub, Name: info.str(m.Name), Picture: info.str(m.Picture)}
	if id.Name == "" {
		id.Name = info.str(m.PreferredUsername)
	}
	switch {
	case p.cfg.EmailsEndpoint != "":
		var list []providerEmail
		// Without its emails the sign-in goes ahead, with no address, rather than failing.
		if err := get(ctx, p.http, p.cfg.EmailsEndpoint, tok.AccessToken, &list); err != nil {
			id.Warning = fmt.Errorf("emails unavailable: %w", err)
		}
		for _, e := range list {
			if e.Primary && e.Verified {
				id.Email, id.EmailVerified = e.Email, true
			}
		}
	case m.Email != "":
		id.Email = info.str(m.Email)
		if m.EmailVerified != "" {
			id.EmailVerified = upstream.Truth(info.at(m.EmailVerified))
		} else {
			id.EmailVerified = p.cfg.TrustEmail
		}
	}
	if raw, err := json.Marshal(info.v); err == nil {
		id.Claims = raw
	}
	if p.cfg.Preset == config.PresetDiscord {
		id.Picture = discordAvatar(sub, id.Picture)
	}
	if u, err := url.Parse(id.Picture); err != nil || u.Scheme != "https" || u.Host == "" {
		id.Picture = "" // only an https image URL is shown
	}
	return id, nil
}

// providerEmail is one entry of a GitHub-style emails endpoint.
type providerEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

var discordHash = regexp.MustCompile(`^(a_)?[0-9a-f]{16,64}$`)

// discordAvatar turns Discord's avatar hash into its CDN URL.
func discordAvatar(id, hash string) string {
	if !discordHash.MatchString(hash) {
		return ""
	}
	return "https://cdn.discordapp.com/avatars/" + url.PathEscape(id) + "/" + hash + ".png"
}

// get fetches a JSON document from a provider API with the access token.
func get(ctx context.Context, hc *http.Client, endpoint, accessToken string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Gatehouse")
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxUserinfo+1))
	if err != nil {
		return err
	}
	if len(body) > maxUserinfo {
		return errors.New("response too large")
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // numeric IDs stay exact (GitHub's are integers)
	return dec.Decode(v)
}

// userinfoDoc is a provider's user info response. Its shape is each provider's own (flat at
// GitHub, under "data" at X, nested objects at Facebook), and the configuration names the
// fields to read, so it is decoded generically and read only through the typed accessors
// below, by a dotted path.
type userinfoDoc struct{ v any }

// at walks a dotted path through nested objects.
func (d *userinfoDoc) at(path string) any {
	if path == "" {
		return nil
	}
	v := d.v
	for _, k := range strings.Split(path, ".") {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = obj[k]
	}
	return v
}

// str reads a string field ("" if missing or not a string).
func (d *userinfoDoc) str(path string) string {
	s, _ := d.at(path).(string)
	return strings.TrimSpace(s)
}

var integerRe = regexp.MustCompile(`^-?[0-9]+$`)

// id reads an account ID: a non-empty string, or an integer (kept exact, as its digits).
func (d *userinfoDoc) id(path string) (string, bool) {
	switch v := d.at(path).(type) {
	case string:
		v = strings.TrimSpace(v)
		return v, v != "" && len(v) <= 255
	case json.Number:
		return v.String(), integerRe.MatchString(v.String())
	}
	return "", false
}
