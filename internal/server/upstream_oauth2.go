package server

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
	"github.com/Imposter/gatehouse/internal/store"
)

// Plain OAuth 2.0 upstreams (type: oauth2): no discovery and no ID token. The access token
// from the code exchange reads the user info endpoint, and the configured claim mapping
// picks the profile out of it.

// maxUserinfo bounds a user info (or emails) response.
const maxUserinfo = 1 << 20

func (s *Server) oauth2Upstream(uc *config.Upstream) *upstreamClient {
	style := oauth2.AuthStyleInHeader
	if uc.TokenEndpointAuthMethod != "client_secret_basic" {
		style = oauth2.AuthStyleInParams // client_secret_post, or none: client_id only
	}
	// The endpoints are https (config checks that), and a redirect must not take the code,
	// the client secret or the access token anywhere that isn't.
	hc := *s.upHTTP
	next := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" && !config.IsLoopbackHost(req.URL.Hostname()) {
			return errors.New("redirected away from https")
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return &upstreamClient{
		cfg: uc,
		oauth: &oauth2.Config{
			ClientID:     uc.ClientID,
			ClientSecret: uc.ClientSecret,
			Endpoint:     oauth2.Endpoint{AuthURL: uc.AuthorizationEndpoint, TokenURL: uc.TokenEndpoint, AuthStyle: style},
			RedirectURL:  s.cfg().URL("/callback/" + uc.ID),
			Scopes:       uc.Scopes,
		},
		http: &hc,
	}
}

// oauth2Profile reads who signed in at a plain OAuth 2.0 upstream.
func (s *Server) oauth2Profile(ctx context.Context, up *upstreamClient, tok *oauth2.Token) (*store.Profile, error) {
	if tok.AccessToken == "" || (tok.TokenType != "" && !strings.EqualFold(tok.TokenType, "bearer")) {
		return nil, fmt.Errorf("token response: want a bearer access token, got type %q", tok.TokenType)
	}
	var info userinfoDoc
	if err := upstreamGet(ctx, up.http, up.cfg.UserinfoEndpoint, tok.AccessToken, &info.v); err != nil {
		return nil, fmt.Errorf("user info: %w", err)
	}
	m := &up.cfg.Claims
	sub, ok := info.id(m.Subject)
	if !ok {
		return nil, fmt.Errorf("user info has no usable %q (the account ID)", m.Subject)
	}
	p := &store.Profile{Upstream: up.cfg.ID, Subject: sub, Name: info.str(m.Name), Picture: info.str(m.Picture)}
	if p.Name == "" {
		p.Name = info.str(m.PreferredUsername)
	}

	var email string
	var verified bool
	switch {
	case up.cfg.EmailsEndpoint != "":
		var list []providerEmail
		if err := upstreamGet(ctx, up.http, up.cfg.EmailsEndpoint, tok.AccessToken, &list); err != nil {
			// The sign-in goes ahead without an email rather than failing.
			s.log.Warn("upstream emails unavailable", "upstream", up.cfg.ID, "err", err)
		}
		for _, e := range list {
			if e.Primary && e.Verified {
				email, verified = e.Email, true
			}
		}
	case m.Email != "":
		email = info.str(m.Email)
		if m.EmailVerified != "" {
			verified = info.boolean(m.EmailVerified)
		} else {
			verified = up.cfg.TrustEmail
		}
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if verified && email != "" && strings.Contains(email, "@") {
		// Only verified addresses are ever used or shown.
		p.Email, p.EmailVerified = email, true
	}

	if keep := s.cfg().KeptUpstreamClaims(); len(keep) > 0 {
		if raw, err := json.Marshal(info.v); err == nil {
			p.Claims = store.KeepClaims(raw, keep)
		}
	}
	if up.cfg.Preset == "discord" {
		p.Picture = discordAvatar(sub, p.Picture)
	}
	if u, err := url.Parse(p.Picture); err != nil || u.Scheme != "https" || u.Host == "" {
		p.Picture = "" // only an https image URL is shown
	}
	return p, nil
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

// upstreamGet fetches a JSON document from a provider API with the access token.
func upstreamGet(ctx context.Context, hc *http.Client, endpoint, accessToken string, v any) error {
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

// boolean reads a true/false field, also "true" as some providers send it. Anything else is
// false.
func (d *userinfoDoc) boolean(path string) bool {
	switch v := d.at(path).(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	}
	return false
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
