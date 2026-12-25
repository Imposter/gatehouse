package store

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// ---- telling a provider that an account is gone --------------------------------------------
//
// Apple expects an app to revoke a person's tokens when it deletes their account. The token
// is kept (sealed) with the identity, and moves here in the transaction that deletes the
// identity, whoever deletes it (the account page, an admin, SCIM, the command line), so it
// can't be lost with it. A worker on every instance then revokes it, retrying while the
// provider can't be reached, like the mail outbox.

// UpstreamRevocation is a provider token waiting to be revoked. It says nothing of whose it
// was.
type UpstreamRevocation struct {
	ID           string `gorm:"column:id;primaryKey"`
	Realm        string `gorm:"column:realm;not null"`
	Upstream     string `gorm:"column:upstream;not null"`
	Token        []byte `gorm:"column:token;not null"`
	Attempts     int    `gorm:"column:attempts;not null;default:0"`
	NextAt       int64  `gorm:"column:next_at;not null;index:upstream_revocations_next"`
	ClaimedUntil int64  `gorm:"column:claimed_until;not null;default:0"`
	Claim        string `gorm:"column:claim;not null;default:''"`
	ExpiresAt    int64  `gorm:"column:expires_at;not null"`
}

func (UpstreamRevocation) TableName() string { return "upstream_revocations" }

// revocationValidFor is how long revoking a token is tried.
const revocationValidFor = 7 * 24 * time.Hour

// queueRevocations moves the tokens of the identities the condition picks, which the
// transaction is about to delete, to the queue.
func queueRevocations(tx *gorm.DB, where string, args ...any) error {
	var ids []Identity
	if err := tx.Select("realm", "upstream", "token").Where(where, args...).Where("token IS NOT NULL").Find(&ids).Error; err != nil {
		return err
	}
	t := now()
	for _, id := range ids {
		if len(id.Token) == 0 {
			continue
		}
		if err := tx.Create(&UpstreamRevocation{ID: NewID(), Realm: id.Realm, Upstream: id.Upstream, Token: id.Token, NextAt: t, ExpiresAt: t + int64(revocationValidFor.Seconds())}).Error; err != nil {
			return err
		}
	}
	return nil
}

// ClaimRevocations claims up to limit of the realm's revocations that are due, for lease. A
// claim counts as an attempt.
func (s *Store) ClaimRevocations(ctx context.Context, lease time.Duration, limit int) ([]*UpstreamRevocation, error) {
	t := now()
	var due []*UpstreamRevocation
	if err := s.q(ctx).Where("realm = ? AND next_at <= ? AND claimed_until <= ?", s.realm, t, t).Order("next_at").Limit(limit).Find(&due).Error; err != nil {
		return nil, err
	}
	var out []*UpstreamRevocation
	for _, r := range due {
		// Compare-and-set: of several instances that picked the same row, one wins.
		claim := NewSecret()
		res := s.q(ctx).Model(&UpstreamRevocation{}).Where("id = ? AND claimed_until <= ? AND next_at <= ?", r.ID, t, t).
			Updates(map[string]any{"claimed_until": t + int64(lease.Seconds()), "claim": claim, "attempts": gorm.Expr("attempts + 1")})
		if res.Error != nil {
			return out, res.Error
		}
		if res.RowsAffected > 0 {
			r.Claim = claim
			r.Attempts++
			out = append(out, r)
		}
	}
	return out, nil
}

// FinishRevocation removes a revocation that was done or given up, if the claim is still the
// caller's.
func (s *Store) FinishRevocation(ctx context.Context, r *UpstreamRevocation) error {
	return s.q(ctx).Where("id = ? AND claim = ?", r.ID, r.Claim).Delete(&UpstreamRevocation{}).Error
}

// RetryRevocation releases a revocation that failed, to be tried again after delay.
func (s *Store) RetryRevocation(ctx context.Context, r *UpstreamRevocation, delay time.Duration) error {
	return s.q(ctx).Model(&UpstreamRevocation{}).Where("id = ? AND claim = ?", r.ID, r.Claim).
		Updates(map[string]any{"claimed_until": 0, "claim": "", "next_at": now() + int64(delay.Seconds())}).Error
}
