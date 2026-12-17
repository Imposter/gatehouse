package store

import (
	"context"
	"time"
)

// Client-initiated backchannel authentication (OpenID Connect CIBA Core 1.0). A request
// goes through the same states as a device authorization (DevicePending, DeviceApproved,
// DeviceDenied) and is polled and redeemed the same way.

// CIBA delivery modes.
const (
	CIBAPoll = "poll"
	CIBAPing = "ping"
)

// CreateCIBA stores a new request under authReqID (only its hash is kept).
func (s *Store) CreateCIBA(ctx context.Context, authReqID string, c *CIBARequest, ttl time.Duration) error {
	t := now()
	row := *c
	row.IDHash, row.Realm, row.CreatedAt, row.ExpiresAt, row.Status = Hash(authReqID), s.realm, t, t+int64(ttl.Seconds()), DevicePending
	row.UsedAt, row.GrantID, row.LastPolledAt = nil, "", 0
	if row.Scopes == nil {
		row.Scopes = []string{}
	}
	return s.q(ctx).Create(&row).Error
}

// CIBAByID finds a request by its auth_req_id, whatever its state.
func (s *Store) CIBAByID(ctx context.Context, authReqID string) (*CIBARequest, error) {
	var c CIBARequest
	if err := s.q(ctx).Take(&c, "id_hash = ? AND realm = ?", Hash(authReqID), s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &c, nil
}

// PendingCIBA lists the user's requests still waiting for them, newest first.
func (s *Store) PendingCIBA(ctx context.Context, userID string) ([]*CIBARequest, error) {
	var out []*CIBARequest
	err := s.q(ctx).Where("user_id = ? AND realm = ? AND status = ? AND expires_at > ?", userID, s.realm, DevicePending, now()).
		Order("created_at DESC").Find(&out).Error
	return out, err
}

// CountPendingCIBA counts the user's requests still waiting for them.
func (s *Store) CountPendingCIBA(ctx context.Context, userID string) (int64, error) {
	var n int64
	err := s.q(ctx).Model(&CIBARequest{}).Where("user_id = ? AND realm = ? AND status = ? AND expires_at > ?", userID, s.realm, DevicePending, now()).Count(&n).Error
	return n, err
}

// DecideCIBA records the user's decision on one of their pending requests (d.UserID must
// be the request's user). It reports false if the request was no longer pending.
func (s *Store) DecideCIBA(ctx context.Context, idHash string, d DeviceDecision) (bool, error) {
	set := map[string]any{"status": DeviceDenied}
	if d.Approve {
		set = map[string]any{"status": DeviceApproved, "session_hash": d.SessionHash, "auth_time": d.AuthTime, "amr": d.AMR}
	}
	res := s.q(ctx).Model(&CIBARequest{}).Where("id_hash = ? AND realm = ? AND user_id = ? AND user_id <> '' AND status = ? AND expires_at > ?",
		idHash, s.realm, d.UserID, DevicePending, now()).Updates(set)
	return res.RowsAffected > 0, res.Error
}

// PollCIBA records a poll of the token endpoint, as PollDevice does.
func (s *Store) PollCIBA(ctx context.Context, idHash string) (slowDown bool, err error) {
	return s.poll(ctx, "ciba_requests", "id_hash", idHash)
}

// RedeemCIBA atomically marks an approved request used and creates the grant and first
// refresh token. It returns ErrNotFound if it was already used.
func (s *Store) RedeemCIBA(ctx context.Context, c *CIBARequest, dpopJKT string, absolute, sliding time.Duration) (*Grant, string, error) {
	g := s.newGrant(c.ClientID, c.UserID, c.Resource, c.Scopes, c.AuthTime, c.AMR, dpopJKT, absolute)
	refresh, err := s.redeemApproved(ctx, "ciba_requests", "id_hash", c.IDHash, g, sliding)
	return g, refresh, err
}
