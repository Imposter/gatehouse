package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Imposter/gatehouse/internal/config"
	"github.com/Imposter/gatehouse/internal/keys"
	"github.com/Imposter/gatehouse/internal/store"
)

// Authorization request hardening: pushed authorization requests (RFC 9126), request
// objects (RFC 9101) and signed authorization responses (JARM).

const (
	// parURNPrefix starts every request_uri the PAR endpoint hands out. Gatehouse takes no
	// other request_uri: it never fetches a request object from a URL.
	parURNPrefix = "urn:ietf:params:oauth:request_uri:"
	challengePAR = "par"

	// requestObjectMaxLife is how far in the future a request object's exp may be, and how
	// long before now its nbf may be.
	requestObjectMaxLife = 10 * time.Minute
	requestObjectLeeway  = 30 * time.Second
	requestObjectTyp     = "oauth-authz-req+jwt"

	// responseModeJWT is JARM's response mode (query.jwt is the same thing for code).
	responseModeJWT = "jwt"
	// jarmLifetime is how long a signed authorization response is valid.
	jarmLifetime = 2 * time.Minute
)

type parResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int64  `json:"expires_in"`
}

// handlePAR is the pushed authorization request endpoint (RFC 9126). The client
// authenticates (a public client as none, with PKCE, as at /authorize), pushes the
// parameters it would send to /authorize, and gets a request_uri that stands for them.
func (s *Server) handlePAR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	form, err := parseForm(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request")
		return
	}
	for k, v := range form {
		if len(v) > 1 && k != "resource" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "duplicate parameter "+k)
			return
		}
	}
	cl, ok := s.authenticateClient(w, r, form, s.cfg().URL("/par"))
	if !ok {
		return
	}
	if !cl.allowsGrant(config.GrantAuthCode) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the client may not use the authorization code grant")
		return
	}
	if form.Has("request_uri") {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "a pushed request can't have a request_uri")
		return
	}
	params, signed := form, false
	if form.Has("request") {
		if params, err = s.requestObject(r.Context(), cl, form.Get("request")); err != nil {
			s.log.Info("request object refused", "client_id", truncate(cl.ID, 256), "reason", err.Error())
			writeOAuthError(w, http.StatusBadRequest, "invalid_request_object", err.Error())
			return
		}
		signed = true
	}
	if cl.RequireSigned && !signed {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "authorization requests must be signed request objects (RFC 9101)")
		return
	}
	p, perr := s.validateAuthRequest(cl, params)
	if perr != nil {
		if perr.code == "invalid_redirect_uri" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is missing or not registered for the client")
			return
		}
		writeOAuthError(w, http.StatusBadRequest, perr.code, perr.desc)
		return
	}
	// A DPoP proof here binds the code to its key, as dpop_jkt does (RFC 9449 §10.1).
	proof, derr := s.checkDPoP(r, "/par", "")
	if derr != nil {
		s.writeDPoPError(w, derr)
		return
	}
	if proof != nil {
		if p.DPoPJKT != "" && p.DPoPJKT != proof.JKT {
			writeOAuthError(w, http.StatusBadRequest, "invalid_dpop_proof", "dpop_jkt does not match the DPoP proof's key")
			return
		}
		p.DPoPJKT = proof.JKT
		s.setDPoPNonce(w)
	}
	out, err := s.putPushed(r.Context(), p)
	if err != nil {
		s.log.Error("store pushed request", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// putPushed keeps a validated authorization request for /authorize, and returns the
// request_uri that stands for it.
func (s *Server) putPushed(ctx context.Context, p *store.AuthParams) (parResponse, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return parResponse{}, err
	}
	key := store.NewSecret()
	ttl := s.cfg().PAR.RequestURITTL.D()
	if err := s.store.PutChallenge(ctx, key, "", challengePAR, data, ttl); err != nil {
		return parResponse{}, err
	}
	return parResponse{RequestURI: parURNPrefix + key, ExpiresIn: int64(ttl.Seconds())}, nil
}

// takePushed uses up a pushed request for client cl: it works once, before it expires, and
// only for the client that pushed it.
func (s *Server) takePushed(ctx context.Context, cl *client, uri string) (*store.AuthParams, error) {
	key, ok := strings.CutPrefix(uri, parURNPrefix)
	if !ok || key == "" || len(key) > 128 {
		return nil, errors.New("not a request_uri from the PAR endpoint")
	}
	_, data, err := s.store.PeekChallenge(ctx, key, challengePAR)
	if err != nil {
		return nil, errors.New("unknown, used or expired request_uri")
	}
	var p store.AuthParams
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.ClientID != cl.ID {
		return nil, errors.New("the request_uri belongs to another client")
	}
	if _, _, err := s.store.TakeChallenge(ctx, key, challengePAR); err != nil {
		return nil, errors.New("request_uri already used")
	}
	return &p, nil
}

// flexString is a request object claim that may be a JSON string or number (max_age).
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		*f = flexString(str)
		return nil
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&n); err != nil {
		return errors.New("must be a string or a number")
	}
	if _, err := strconv.ParseInt(n.String(), 10, 64); err != nil {
		return errors.New("must be an integer")
	}
	*f = flexString(n.String())
	return nil
}

// stringList is a request object claim that may be one string or a list of them (resource).
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "null" {
		*l = nil // as if absent
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("must be a string or a list of strings")
	}
	*l = many
	return nil
}

// requestObjectClaims are the claims of a request object: its JWT claims and the
// authorization request parameters Gatehouse knows (others are ignored, as at /authorize).
type requestObjectClaims struct {
	jwt.Claims
	ClientID            *string    `json:"client_id"`
	ResponseType        string     `json:"response_type"`
	ResponseMode        string     `json:"response_mode"`
	RedirectURI         string     `json:"redirect_uri"`
	Scope               string     `json:"scope"`
	State               string     `json:"state"`
	Nonce               string     `json:"nonce"`
	CodeChallenge       string     `json:"code_challenge"`
	CodeChallengeMethod string     `json:"code_challenge_method"`
	Prompt              string     `json:"prompt"`
	MaxAge              flexString `json:"max_age"`
	Resource            stringList `json:"resource"`
	DPoPJKT             string     `json:"dpop_jkt"`
	UILocales           string     `json:"ui_locales"`
	ACRValues           string     `json:"acr_values"`
	// ClaimsReq is the claims parameter (only acr is read; refused without acr levels).
	ClaimsReq json.RawMessage `json:"claims"`
	// Refused when present.
	Request    json.RawMessage `json:"request"`
	RequestURI json.RawMessage `json:"request_uri"`
}

// params are the request object's authorization request parameters, as a form.
func (c *requestObjectClaims) params(clientID string) url.Values {
	v := url.Values{"client_id": {clientID}}
	for k, x := range map[string]string{
		"response_type": c.ResponseType, "response_mode": c.ResponseMode, "redirect_uri": c.RedirectURI,
		"scope": c.Scope, "state": c.State, "nonce": c.Nonce, "code_challenge": c.CodeChallenge,
		"code_challenge_method": c.CodeChallengeMethod, "prompt": c.Prompt, "max_age": string(c.MaxAge), "dpop_jkt": c.DPoPJKT,
		"ui_locales": c.UILocales, "acr_values": c.ACRValues, "claims": string(c.ClaimsReq),
	} {
		if x != "" {
			v.Set(k, x)
		}
	}
	if len(c.Resource) > 0 {
		v["resource"] = c.Resource
	}
	return v
}

// requestObject checks a request object (RFC 9101) of client cl and returns the
// authorization request parameters it holds (and client_id).
func (s *Server) requestObject(ctx context.Context, cl *client, raw string) (url.Values, error) {
	if strings.Count(raw, ".") != 2 {
		return nil, errors.New("only signed (JWS) request objects are supported; encrypted and unsigned ones are not")
	}
	tok, err := jwt.ParseSigned(raw, keys.Supported)
	if err != nil || len(tok.Headers) != 1 {
		return nil, errors.New("not a JWS signed with an asymmetric algorithm")
	}
	if t, ok := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string); ok {
		t = strings.TrimPrefix(strings.ToLower(t), "application/")
		if t != requestObjectTyp && t != "jwt" {
			return nil, errors.New("typ must be " + requestObjectTyp)
		}
	}
	if cl.JWKS == nil && cl.JWKSURI == "" {
		return nil, errors.New("the client has no registered keys to sign request objects with")
	}
	var c requestObjectClaims
	if err := s.verifyClientSigned(ctx, cl, tok, &c); err != nil {
		return nil, err
	}
	if c.Issuer != cl.ID {
		return nil, errors.New("iss must be the client_id")
	}
	if c.ClientID != nil && *c.ClientID != cl.ID {
		return nil, errors.New("client_id does not match")
	}
	if len(c.Audience) == 0 {
		return nil, errors.New("aud must be the issuer")
	}
	for _, a := range c.Audience {
		if a != s.cfg().Issuer {
			return nil, errors.New("aud must be the issuer")
		}
	}
	if c.Request != nil || c.RequestURI != nil {
		return nil, errors.New("request and request_uri can't be inside a request object")
	}
	if c.ClaimsReq != nil && !s.cfg().ACREnabled() {
		return nil, errors.New("the claims parameter is not supported")
	}
	now := time.Now()
	if c.Expiry == nil {
		return nil, errors.New("no exp")
	}
	exp := c.Expiry.Time()
	if now.After(exp.Add(requestObjectLeeway)) {
		return nil, errors.New("expired")
	}
	if exp.After(now.Add(requestObjectMaxLife + requestObjectLeeway)) {
		return nil, errors.New("exp is too far in the future")
	}
	if nbf := c.NotBefore; nbf != nil && (nbf.Time().After(now.Add(requestObjectLeeway)) || nbf.Time().Before(now.Add(-requestObjectMaxLife))) {
		return nil, errors.New("nbf is in the future or too long ago")
	}
	if iat := c.IssuedAt; iat != nil && iat.Time().After(now.Add(requestObjectLeeway)) {
		return nil, errors.New("issued in the future")
	}
	if c.ID != "" {
		if len(c.ID) > 512 {
			return nil, errors.New("jti is too long")
		}
		fresh, err := s.store.UseJTI(ctx, store.JTIRequest, cl.ID, c.ID, exp.Add(requestObjectLeeway).Unix())
		if err != nil {
			return nil, err
		}
		if !fresh {
			return nil, errors.New("jti was already used")
		}
	}
	return c.params(cl.ID), nil
}

// responseAlg signs the client's JARM responses: its ID token algorithm.
func (s *Server) responseAlg(cl *client) string {
	if cl.SigningAlg != "" {
		return cl.SigningAlg
	}
	return string(s.keys.Default())
}

// jarmClaims are a JARM authorization response.
type jarmClaims struct {
	Issuer           string `json:"iss"`
	Audience         string `json:"aud"`
	IssuedAt         int64  `json:"iat"`
	Expiry           int64  `json:"exp"`
	Code             string `json:"code,omitempty"`
	State            string `json:"state,omitempty"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// jarmResponse is a JARM authorization response: the response parameters, state and iss in
// a JWT for the client (aud), valid for a short time.
func (s *Server) jarmResponse(p *store.AuthParams, params url.Values) (string, error) {
	now := time.Now()
	c := jarmClaims{
		Issuer: s.cfg().Issuer, Audience: p.ClientID, IssuedAt: now.Unix(), Expiry: now.Add(jarmLifetime).Unix(),
		Code: params.Get("code"), State: p.State, Error: params.Get("error"), ErrorDescription: params.Get("error_description"),
	}
	return s.keys.Sign(keys.TypID, c, p.ResponseAlg)
}
