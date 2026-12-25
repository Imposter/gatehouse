package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Imposter/gatehouse/internal/clientnet"
	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// RFC 7591 Dynamic Client Registration (off unless dcr.enabled). Kept narrow: redirect
// hosts are allowlisted, registrations are capped, and secrets are stored hashed.

type dcrMetadata struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope,omitempty"`
	IDTokenAlg              string   `json:"id_token_signed_response_alg,omitempty"`
	// JWKS holds the public keys of a private_key_jwt client. jwks_uri is refused: open
	// registration must not make Gatehouse fetch URLs anyone names.
	JWKS    json.RawMessage `json:"jwks,omitempty"`
	JWKSURI string          `json:"jwks_uri,omitempty"`
	// Back-channel logout (OpenID Connect Back-Channel Logout 1.0 §2.2): https, on one of
	// the hosts redirect URIs may use, and delivered only to public addresses.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required,omitempty"`
}

// dcrResponse is the client information response (RFC 7591 §3.2.1).
type dcrResponse struct {
	ClientID         string `json:"client_id"`
	ClientIDIssuedAt int64  `json:"client_id_issued_at"`
	ClientSecret     string `json:"client_secret,omitempty"`
	// With a secret: 0, it doesn't expire.
	ClientSecretExpiresAt   *int64          `json:"client_secret_expires_at,omitempty"`
	RedirectURIs            []string        `json:"redirect_uris"`
	ClientName              string          `json:"client_name"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	IDTokenAlg              string          `json:"id_token_signed_response_alg,omitempty"`
	JWKS                    json.RawMessage `json:"jwks,omitempty"`
	BackchannelLogoutURI    string          `json:"backchannel_logout_uri,omitempty"`
	// Sent with backchannel_logout_uri.
	BackchannelLogoutSessionRequired *bool `json:"backchannel_logout_session_required,omitempty"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	var meta dcrMetadata
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&meta); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "body must be JSON client metadata")
		return
	}
	bad := func(code, desc string) { writeOAuthError(w, http.StatusBadRequest, code, desc) }
	if len(meta.RedirectURIs) == 0 {
		bad("invalid_redirect_uri", "redirect_uris is required")
		return
	}
	for _, ru := range meta.RedirectURIs {
		u, err := url.Parse(ru)
		if err != nil || u.Fragment != "" || strings.Contains(ru, "#") {
			bad("invalid_redirect_uri", "invalid redirect URI")
			return
		}
		switch {
		case u.Scheme == "http" && config.IsLoopbackHost(u.Hostname()):
			if !*s.cfg().DCR.AllowLoopbackRedirect {
				bad("invalid_redirect_uri", "loopback redirect URIs are not allowed")
				return
			}
		case u.Scheme == "https" && slices.Contains(s.cfg().DCR.RedirectHosts, strings.ToLower(u.Hostname())):
		default:
			bad("invalid_redirect_uri", "redirect host is not allowed")
			return
		}
	}
	switch meta.TokenEndpointAuthMethod {
	case "":
		meta.TokenEndpointAuthMethod = "none"
	case "none", "client_secret_basic", "client_secret_post", "private_key_jwt":
	default:
		bad("invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}
	if meta.JWKSURI != "" {
		bad("invalid_client_metadata", "jwks_uri is not supported: register the keys inline as jwks")
		return
	}
	if meta.TokenEndpointAuthMethod == "private_key_jwt" {
		if _, err := keys.ParseClientJWKS(meta.JWKS); err != nil {
			bad("invalid_client_metadata", "jwks: "+err.Error())
			return
		}
	} else if len(meta.JWKS) > 0 {
		bad("invalid_client_metadata", "jwks is only for private_key_jwt")
		return
	}
	if len(meta.GrantTypes) == 0 {
		meta.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	// Grant types Gatehouse doesn't support are dropped, not refused (RFC 7591 §3.2.1 lets
	// the server change the metadata; the response says what was registered). A client
	// only ever gets authorization_code and refresh_token anyway.
	var kept, dropped []string
	for _, g := range meta.GrantTypes {
		if g == "authorization_code" || g == "refresh_token" {
			kept = append(kept, g)
		} else {
			dropped = append(dropped, truncate(g, 128))
		}
	}
	if len(kept) == 0 {
		bad("invalid_client_metadata", "unsupported grant type")
		return
	}
	if len(dropped) > 0 {
		s.log.Debug("registration lists unsupported grant types; ignored", "grant_types", dropped)
	}
	meta.GrantTypes = slices.Compact(kept)
	if len(meta.ResponseTypes) == 0 {
		meta.ResponseTypes = []string{"code"}
	}
	if !slices.Equal(meta.ResponseTypes, []string{"code"}) {
		bad("invalid_client_metadata", "response_types must be [\"code\"]")
		return
	}
	if meta.IDTokenAlg != "" && !s.keys.Enabled(meta.IDTokenAlg) {
		bad("invalid_client_metadata", "id_token_signed_response_alg is not supported")
		return
	}
	if meta.BackchannelLogoutURI != "" {
		u, err := url.Parse(meta.BackchannelLogoutURI)
		if err != nil || u.Scheme != "https" || config.ValidateNotificationURI(meta.BackchannelLogoutURI) != nil ||
			!slices.Contains(s.cfg().DCR.RedirectHosts, strings.ToLower(u.Hostname())) {
			bad("invalid_client_metadata", "backchannel_logout_uri must be an https URL on a host redirect URIs may use")
			return
		}
	} else if meta.BackchannelLogoutSessionRequired {
		bad("invalid_client_metadata", "backchannel_logout_session_required needs backchannel_logout_uri")
		return
	}
	if len(meta.ClientName) > 128 {
		meta.ClientName = meta.ClientName[:128]
	}
	id := "dcr_" + store.NewID()
	secret, secretHash := "", ""
	if meta.TokenEndpointAuthMethod == "client_secret_basic" || meta.TokenEndpointAuthMethod == "client_secret_post" {
		secret = store.NewSecret()
		secretHash = store.Hash(secret)
	}
	raw, _ := json.Marshal(meta)
	// Counted and inserted together; clients never used are pruned after a day.
	if err := s.store.CreateDCRClientCapped(r.Context(), &store.DCRClient{ClientID: id, SecretHash: secretHash, Metadata: raw}, s.cfg().DCR.MaxClients, clientnet.Source(ipFrom(r.Context())), clientnet.Prefix(ipFrom(r.Context()), 32, 48)); err != nil {
		if errors.Is(err, store.ErrFull) {
			bad("invalid_client_metadata", "client registration limit reached")
			return
		}
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	s.audit(r, store.AuditEvent{Event: "client_registered", ClientID: id, Detail: map[string]any{"name": meta.ClientName}})
	resp := dcrResponse{
		ClientID:                id,
		ClientIDIssuedAt:        time.Now().Unix(),
		RedirectURIs:            meta.RedirectURIs,
		ClientName:              meta.ClientName,
		TokenEndpointAuthMethod: meta.TokenEndpointAuthMethod,
		GrantTypes:              meta.GrantTypes,
		ResponseTypes:           meta.ResponseTypes,
		IDTokenAlg:              meta.IDTokenAlg,
		JWKS:                    meta.JWKS,
	}
	if meta.BackchannelLogoutURI != "" {
		required := meta.BackchannelLogoutSessionRequired
		resp.BackchannelLogoutURI, resp.BackchannelLogoutSessionRequired = meta.BackchannelLogoutURI, &required
	}
	if secret != "" {
		never := int64(0)
		resp.ClientSecret, resp.ClientSecretExpiresAt = secret, &never
	}
	writeJSON(w, http.StatusCreated, resp)
}
