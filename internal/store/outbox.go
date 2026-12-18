package store

import (
	"context"
	"strings"
	"time"

	"gorm.io/gorm"
)

// ---- mail outbox ---------------------------------------------------------------------------
//
// Account emails wait in mail_outbox until a worker (any instance's) has handed them to the
// mail server, so a restart or a mail server that is down for a while loses nothing. Mail to
// one recipient goes out in the order it was queued, and each realm's worker (with the
// realm's own smtp settings) sends only the realm's mail: only the oldest message for a recipient
// can be claimed, and it stays in the table, holding the others back, until it is sent or
// given up. A claim is a lease: a worker that dies mid-send loses it when it runs out, and
// another sends the message again (so a message can, rarely, arrive twice).

// OutboxMail is one queued message. Body is sealed by the server (it holds working links),
// so the store never sees it in the clear.
type OutboxMail struct {
	ID        int64
	Recipient string
	Body      []byte
	Attempts  int
	CreatedAt int64
	ExpiresAt int64
	Claim     string
}

// EnqueueMail queues a message for recipient that is worth sending until validFor has passed.
func (s *Store) EnqueueMail(ctx context.Context, recipient string, body []byte, validFor time.Duration) error {
	t := now()
	return s.q(ctx).Create(&mailOutbox{
		Realm: s.realm, Recipient: strings.ToLower(recipient), Body: body, NextAt: t, CreatedAt: t,
		ExpiresAt: t + int64(validFor.Seconds()),
	}).Error
}

// ClaimMail claims up to limit messages that are due, for lease, each the oldest message for
// its recipient, so no two are for the same recipient. A claim counts as an attempt.
func (s *Store) ClaimMail(ctx context.Context, lease time.Duration, limit int) ([]*OutboxMail, error) {
	t := now()
	var ids []int64
	err := s.q(ctx).Raw(`SELECT o.id FROM mail_outbox o
		WHERE o.realm = ? AND o.next_at <= ? AND o.claimed_until <= ?
		AND NOT EXISTS (SELECT 1 FROM mail_outbox p WHERE p.realm = o.realm AND p.recipient = o.recipient AND p.id < o.id)
		ORDER BY o.id LIMIT ?`, s.realm, t, t, limit).Scan(&ids).Error
	if err != nil {
		return nil, err
	}
	var out []*OutboxMail
	for _, id := range ids {
		claim := NewSecret()
		// Compare-and-set: of several instances that picked the same row, one wins.
		res := s.q(ctx).Model(&mailOutbox{}).Where("id = ? AND claimed_until <= ? AND next_at <= ?", id, t, t).
			Updates(map[string]any{"claimed_until": t + int64(lease.Seconds()), "claim": claim, "attempts": gorm.Expr("attempts + 1")})
		if res.Error != nil {
			return out, res.Error
		}
		if res.RowsAffected == 0 {
			continue
		}
		var row mailOutbox
		if err := s.q(ctx).Take(&row, "id = ?", id).Error; err != nil {
			return out, notFound(err)
		}
		out = append(out, &OutboxMail{ID: row.ID, Recipient: row.Recipient, Body: row.Body, Attempts: row.Attempts,
			CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt, Claim: row.Claim})
	}
	return out, nil
}

// FinishMail removes a message that was sent or given up, if the claim is still the
// caller's.
func (s *Store) FinishMail(ctx context.Context, m *OutboxMail) error {
	return s.q(ctx).Where("id = ? AND claim = ?", m.ID, m.Claim).Delete(&mailOutbox{}).Error
}

// RetryMail releases a message that failed to send, to be tried again after delay.
func (s *Store) RetryMail(ctx context.Context, m *OutboxMail, delay time.Duration) error {
	return s.q(ctx).Model(&mailOutbox{}).Where("id = ? AND claim = ?", m.ID, m.Claim).
		Updates(map[string]any{"claimed_until": 0, "claim": "", "next_at": now() + int64(delay.Seconds())}).Error
}

// PendingMail counts the realm's messages still queued.
func (s *Store) PendingMail(ctx context.Context) (int64, error) {
	var n int64
	return n, s.q(ctx).Model(&mailOutbox{}).Where("realm = ?", s.realm).Count(&n).Error
}
