package store

import (
	"context"
	"encoding/json"
	"time"

	"gorm.io/gorm"
)

// ---- webhooks ------------------------------------------------------------------------------
//
// Every audited action can be sent on to webhooks: Audit asks the store's EventRouter (set
// with WithEvents) which of the realm's webhooks want the event, and queues one delivery
// for each in webhook_deliveries in the same transaction as the audit row, so an event is
// either recorded and queued or neither. A worker on any instance claims due deliveries
// (a lease, as for the other outboxes) and sends them; a failed one is retried with
// exponential backoff until its webhook's retry_for has passed. Deliveries are at least
// once (a worker that dies mid-send loses its lease and another sends the message again,
// with the same message ID), and in no particular order. Finished deliveries stay in the
// table for the delivery log and redelivery, and are pruned after WebhookLogKept.

// Delivery statuses.
const (
	WebhookPending   = "pending"
	WebhookDelivered = "delivered"
	WebhookFailed    = "failed"
)

// WebhookLogKept is how long finished deliveries are kept.
const WebhookLogKept = 7 * 24 * time.Hour

// EventRouter decides which webhooks an audit event goes to and what each is sent. st is
// the realm's store, for looking up what an event refers to.
type EventRouter interface {
	Route(ctx context.Context, st *Store, e *AuditEvent) []*WebhookMessage
}

// WebhookMessage is one event for one webhook.
type WebhookMessage struct {
	WebhookID string
	// MsgID is the message's stable ID (webhook-id): the same on every attempt and
	// redelivery, for receivers to drop duplicates by.
	MsgID     string
	EventType string
	Payload   []byte
	// RetryFor bounds the retries.
	RetryFor time.Duration
}

// WithEvents returns the store with r routing its audit events to webhooks.
func (s *Store) WithEvents(r EventRouter) *Store {
	c := *s
	c.events = r
	return &c
}

// WebhookDelivery is a queued or finished delivery, as the admin API and CLI show it
// (without the payload) and the worker sends it (with it).
type WebhookDelivery struct {
	ID            int64  `json:"id"`
	WebhookID     string `json:"webhook_id"`
	MsgID         string `json:"msg_id"`
	EventType     string `json:"event_type"`
	Status        string `json:"status"`
	Attempts      int    `json:"attempts"`
	CreatedAt     int64  `json:"created_at"`
	NextAt        int64  `json:"next_at,omitempty"`
	LastAttemptAt int64  `json:"last_attempt_at,omitempty"`
	LastStatus    int    `json:"last_status,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	DeliveredAt   int64  `json:"delivered_at,omitempty"`
	ExpiresAt     int64  `json:"expires_at"`
	// Payload is the body sent, for the worker (and the admin API, on request).
	Payload json.RawMessage `json:"payload,omitempty"`
	Claim   string          `json:"-"`
}

func (r *webhookDelivery) public(withPayload bool) *WebhookDelivery {
	d := &WebhookDelivery{ID: r.ID, WebhookID: r.WebhookID, MsgID: r.MsgID, EventType: r.EventType, Status: r.Status,
		Attempts: r.Attempts, CreatedAt: r.CreatedAt, LastAttemptAt: r.LastAttemptAt, LastStatus: r.LastStatus,
		LastError: r.LastError, DeliveredAt: r.DeliveredAt, ExpiresAt: r.ExpiresAt, Claim: r.Claim}
	if r.Status == WebhookPending {
		d.NextAt = r.NextAt
	}
	if withPayload {
		d.Payload = r.Payload
	}
	return d
}

func webhookRows(realm string, t int64, msgs []*WebhookMessage) []webhookDelivery {
	rows := make([]webhookDelivery, 0, len(msgs))
	for _, m := range msgs {
		rows = append(rows, webhookDelivery{Realm: realm, WebhookID: m.WebhookID, MsgID: m.MsgID, EventType: m.EventType,
			Payload: m.Payload, Status: WebhookPending, NextAt: t, CreatedAt: t, ExpiresAt: t + int64(m.RetryFor.Seconds())})
	}
	return rows
}

// EnqueueWebhook queues messages outside the audit log (a test event).
func (s *Store) EnqueueWebhook(ctx context.Context, msgs ...*WebhookMessage) error {
	if len(msgs) == 0 {
		return nil
	}
	rows := webhookRows(s.realm, now(), msgs)
	return s.q(ctx).Create(&rows).Error
}

// ClaimWebhookDeliveries claims up to limit due deliveries for lease (a compare-and-set,
// so of several instances one wins each). A claim counts as an attempt.
func (s *Store) ClaimWebhookDeliveries(ctx context.Context, lease time.Duration, limit int) ([]*WebhookDelivery, error) {
	t := now()
	var ids []int64
	err := s.q(ctx).Model(&webhookDelivery{}).Where("realm = ? AND status = ? AND next_at <= ? AND claimed_until <= ?", s.realm, WebhookPending, t, t).
		Order("id").Limit(limit).Pluck("id", &ids).Error
	if err != nil {
		return nil, err
	}
	var out []*WebhookDelivery
	for _, id := range ids {
		claim := NewSecret()
		res := s.q(ctx).Model(&webhookDelivery{}).Where("id = ? AND status = ? AND claimed_until <= ? AND next_at <= ?", id, WebhookPending, t, t).
			Updates(map[string]any{"claimed_until": t + int64(lease.Seconds()), "claim": claim, "attempts": gorm.Expr("attempts + 1"), "last_attempt_at": t})
		if res.Error != nil {
			return out, res.Error
		}
		if res.RowsAffected == 0 {
			continue
		}
		var row webhookDelivery
		if err := s.q(ctx).Take(&row, "id = ?", id).Error; err != nil {
			return out, notFound(err)
		}
		out = append(out, row.public(true))
	}
	return out, nil
}

// WebhookResult is how an attempt went.
type WebhookResult struct {
	Status int    // the HTTP status, or 0 if there was no answer
	Error  string // why it failed, short
}

// FinishWebhookDelivery records an attempt that settled a delivery: delivered, or (given
// up) failed. It reports false if the claim was no longer the caller's.
func (s *Store) FinishWebhookDelivery(ctx context.Context, d *WebhookDelivery, delivered bool, r WebhookResult) (bool, error) {
	set := map[string]any{"claimed_until": 0, "claim": "", "last_status": r.Status, "last_error": truncate(r.Error, 300), "status": WebhookFailed}
	if delivered {
		set["status"], set["delivered_at"] = WebhookDelivered, now()
	}
	res := s.q(ctx).Model(&webhookDelivery{}).Where("id = ? AND claim = ?", d.ID, d.Claim).Updates(set)
	return res.RowsAffected == 1, res.Error
}

// RetryWebhookDelivery releases a delivery whose attempt failed, to be tried after delay.
func (s *Store) RetryWebhookDelivery(ctx context.Context, d *WebhookDelivery, delay time.Duration, r WebhookResult) error {
	return s.q(ctx).Model(&webhookDelivery{}).Where("id = ? AND claim = ?", d.ID, d.Claim).
		Updates(map[string]any{"claimed_until": 0, "claim": "", "next_at": now() + int64(delay.Seconds()),
			"last_status": r.Status, "last_error": truncate(r.Error, 300)}).Error
}

// Redeliver queues a finished (or pending) delivery to be sent again now, with the same
// message ID and payload, retried for retryFor from now.
func (s *Store) Redeliver(ctx context.Context, webhookID string, id int64, retryFor time.Duration) error {
	t := now()
	res := s.q(ctx).Model(&webhookDelivery{}).Where("id = ? AND realm = ? AND webhook_id = ?", id, s.realm, webhookID).
		Updates(map[string]any{"status": WebhookPending, "next_at": t, "claimed_until": 0, "claim": "", "attempts": 0,
			"expires_at": t + int64(retryFor.Seconds()), "delivered_at": 0})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// WebhookFilter selects deliveries for the delivery log.
type WebhookFilter struct {
	WebhookID string
	Status    string // empty: any
	Limit     int
	Payload   bool // include each delivery's payload
}

// WebhookDeliveries lists the realm's deliveries, newest first.
func (s *Store) WebhookDeliveries(ctx context.Context, f WebhookFilter) ([]*WebhookDelivery, error) {
	q := s.q(ctx).Where("realm = ?", s.realm).Order("id DESC").Limit(max(1, min(f.Limit, 1000)))
	if f.WebhookID != "" {
		q = q.Where("webhook_id = ?", f.WebhookID)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	var rows []webhookDelivery
	if err := q.Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*WebhookDelivery, 0, len(rows))
	for i := range rows {
		out = append(out, rows[i].public(f.Payload))
	}
	return out, nil
}

// WebhookDelivery returns one of the realm's deliveries, with its payload.
func (s *Store) WebhookDelivery(ctx context.Context, webhookID string, id int64) (*WebhookDelivery, error) {
	var row webhookDelivery
	if err := s.q(ctx).Take(&row, "id = ? AND realm = ? AND webhook_id = ?", id, s.realm, webhookID).Error; err != nil {
		return nil, notFound(err)
	}
	return row.public(true), nil
}

// QueueStats is the state of an outbox: how many are waiting, and the oldest's age.
type QueueStats struct {
	Pending       int64
	OldestCreated int64 // unix time; 0 when nothing waits
}

// WebhookQueue reports the realm's pending webhook deliveries.
func (s *Store) WebhookQueue(ctx context.Context) (QueueStats, error) {
	return s.queueStats(ctx, &webhookDelivery{}, "realm = ? AND status = ?", s.realm, WebhookPending)
}

// MailQueue reports the realm's queued account emails.
func (s *Store) MailQueue(ctx context.Context) (QueueStats, error) {
	return s.queueStats(ctx, &mailOutbox{}, "realm = ?", s.realm)
}

// BackchannelQueue reports the realm's queued back-channel notifications.
func (s *Store) BackchannelQueue(ctx context.Context) (QueueStats, error) {
	return s.queueStats(ctx, &outboxRow{}, "realm = ?", s.realm)
}

func (s *Store) queueStats(ctx context.Context, model any, where string, args ...any) (QueueStats, error) {
	var r struct {
		N      int64
		Oldest *int64
	}
	err := s.q(ctx).Model(model).Select("COUNT(*) AS n, MIN(created_at) AS oldest").Where(where, args...).Scan(&r).Error
	st := QueueStats{Pending: r.N}
	if r.Oldest != nil {
		st.OldestCreated = *r.Oldest
	}
	return st, err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// CountWebhookDeliveries counts a webhook's deliveries with a status.
func (s *Store) CountWebhookDeliveries(ctx context.Context, webhookID, status string) (int64, error) {
	var n int64
	return n, s.q(ctx).Model(&webhookDelivery{}).Where("realm = ? AND webhook_id = ? AND status = ?", s.realm, webhookID, status).Count(&n).Error
}
