package verifier

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// LogoutEvent is the events member of a back-channel logout token.
const LogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// LogoutClaims are the claims of a Gatehouse logout token (OpenID Connect Back-Channel
// Logout 1.0). SessionID is the sid of the ID tokens issued in the session that ended;
// with no SessionID, every session of Subject at this client ends.
type LogoutClaims struct {
	Issuer    string           `json:"iss"`
	Subject   string           `json:"sub"`
	Audience  jwt.Audience     `json:"aud"`
	IssuedAt  *jwt.NumericDate `json:"iat"`
	Expiry    *jwt.NumericDate `json:"exp"`
	ID        string           `json:"jti"`
	SessionID string           `json:"sid"`
}

// VerifyLogout checks a logout token for the client named by Config.Audience (its
// client_id): the signature, the logout+jwt type, the exact issuer and audience, iat and
// exp, the back-channel logout event, a sub or sid, and no nonce (spec section 2.6). Replays
// are the caller's to refuse, by ID, if it cares: ending a session twice is harmless.
func (v *Verifier) VerifyLogout(ctx context.Context, raw string) (*LogoutClaims, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tok, err := jwt.ParseSigned(raw, v.cfg.Algorithms)
	if err != nil || len(tok.Headers) != 1 {
		return nil, ErrInvalid
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, "logout+jwt") && !strings.EqualFold(typ, "application/logout+jwt") {
		return nil, ErrInvalid // an ID token can't be passed off as a logout token
	}
	key, err := v.key(ctx, h.KeyID)
	if err != nil {
		return nil, err
	}
	if key.Algorithm != "" && key.Algorithm != h.Algorithm {
		return nil, ErrInvalid
	}
	var c LogoutClaims
	var extra struct {
		Events map[string]json.RawMessage `json:"events"`
		Nonce  json.RawMessage            `json:"nonce"`
	}
	var std jwt.Claims
	if err := tok.Claims(key.Key, &c, &extra, &std); err != nil {
		return nil, ErrInvalid
	}
	now := time.Now()
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: v.cfg.Issuer, AnyAudience: jwt.Audience{v.cfg.Audience}, Time: now}, v.cfg.Leeway); err != nil {
		return nil, ErrInvalid
	}
	if std.Expiry == nil || std.IssuedAt == nil || std.IssuedAt.Time().Before(now.Add(-10*time.Minute)) {
		return nil, ErrInvalid
	}
	ev, ok := extra.Events[LogoutEvent]
	if !ok || !strings.HasPrefix(strings.TrimSpace(string(ev)), "{") {
		return nil, ErrInvalid
	}
	if len(extra.Nonce) > 0 || (c.Subject == "" && c.SessionID == "") {
		return nil, ErrInvalid
	}
	return &c, nil
}

// LogoutHandler is a backchannel_logout_uri endpoint: it verifies the POSTed logout_token
// and calls end, answering 200 when end succeeds and 400 when the token is invalid (spec
// section 2.8). end should end the local session with that sid, or every session of the
// subject when there is no sid.
func (v *Verifier) LogoutHandler(end func(ctx context.Context, c *LogoutClaims) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		c, err := v.VerifyLogout(r.Context(), r.PostFormValue("logout_token"))
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_request"}` + "\n"))
			return
		}
		if err := end(r.Context(), c); err != nil {
			w.WriteHeader(http.StatusInternalServerError) // Gatehouse retries
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}
