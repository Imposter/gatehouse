package store

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ---- back-channel logout (OpenID Connect Back-Channel Logout 1.0) ------------------------
//
// A session that hands an ID token to a client taking back-channel logout records the
// client (rp_sessions). When the session ends, however it ends here (signed out, revoked on
// the account page, the user's password reset, the user disabled or deleted), the same
// transaction queues a logout for each client it recorded in backchannel_outbox and forgets
// them; a worker on any instance signs the logout tokens and delivers them. Revoking a
// user's grant with a client (or the user's whole account) also queues a logout for the
// user (sub, without sid) to every client the user had a grant or session with, since the
// client may hold sessions of the user that no Gatehouse session still backs.

// Delivery kinds.
const (
	DeliverLogout   = "logout"    // a back-channel logout token
	DeliverCIBAPing = "ciba_ping" // a CIBA ping notification
)

// LogoutValidFor is how long a logout is retried for a client that can't be reached.
const LogoutValidFor = 24 * time.Hour

// SID is the sid claim of a session: the start of its ID's hash, which identifies the
// session to clients without being a secret.
func SID(sessionHash string) string {
	if len(sessionHash) < 32 {
		return sessionHash
	}
	return sessionHash[:32]
}

// RecordRPSession records that a session gave clientID an ID token, so the client hears
// when the session ends. If the session ended meanwhile, the logout is queued at once.
func (s *Store) RecordRPSession(ctx context.Context, sessionHash, clientID, userID string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		row := rpSession{SessionHash: sessionHash, ClientID: clientID, Realm: s.realm, UserID: userID, SID: SID(sessionHash), CreatedAt: now()}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			return err
		}
		live, err := exists(tx.Model(&Session{}).Where("id_hash = ? AND realm = ? AND revoked_at IS NULL AND expires_at > ?", sessionHash, s.realm, now()))
		if err != nil || live {
			return err
		}
		return s.queueSessionLogouts(tx, "session_hash = ?", sessionHash)
	})
}

// MoveRPSessions hands the clients a session gave ID tokens to over to the session that
// replaces it (the same user signing in again in the same browser). They keep the sid
// they know.
func (s *Store) MoveRPSessions(ctx context.Context, fromHash, toHash string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		var rows []rpSession
		if err := tx.Where("session_hash = ? AND realm = ?", fromHash, s.realm).Find(&rows).Error; err != nil {
			return err
		}
		for _, r := range rows {
			r.SessionHash = toHash
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&r).Error; err != nil {
				return err
			}
		}
		return tx.Where("session_hash = ? AND realm = ?", fromHash, s.realm).Delete(&rpSession{}).Error
	})
}

// RPSessionBySID finds the session that a client was told of by its sid (a SAML
// service provider's SessionIndex): the session's hash and its user.
func (s *Store) RPSessionBySID(ctx context.Context, clientID, sid string) (sessionHash, userID string, err error) {
	var row rpSession
	err = s.q(ctx).Take(&row, "realm = ? AND client_id = ? AND sid = ?", s.realm, clientID, sid).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	return row.SessionHash, row.UserID, nil
}

// ForgetRPSession forgets that a session told a client of itself: the client asked to end
// it, so it isn't sent a logout when the session ends.
func (s *Store) ForgetRPSession(ctx context.Context, sessionHash, clientID string) error {
	return s.q(ctx).Where("realm = ? AND session_hash = ? AND client_id = ?", s.realm, sessionHash, clientID).Delete(&rpSession{}).Error
}

// queueSessionLogouts queues a logout (sub and sid) for each recorded client of the
// sessions that match, and forgets them.
func (s *Store) queueSessionLogouts(tx *gorm.DB, where string, args ...any) error {
	var rows []rpSession
	if err := tx.Where("realm = ?", s.realm).Where(where, args...).Find(&rows).Error; err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	t := now()
	out := make([]outboxRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, outboxRow{Realm: s.realm, Kind: DeliverLogout, ClientID: r.ClientID, Subject: r.UserID, SID: r.SID,
			NextAt: t, CreatedAt: t, ExpiresAt: t + int64(LogoutValidFor.Seconds())})
	}
	if err := tx.Create(&out).Error; err != nil {
		return err
	}
	return tx.Where("realm = ?", s.realm).Where(where, args...).Delete(&rpSession{}).Error
}

// queueUserLogouts queues a logout of the user (sub only) for each client: the server
// drops it for clients that don't take back-channel logout, or need a sid.
func (s *Store) queueUserLogouts(tx *gorm.DB, userID string, clientIDs []string) error {
	seen := map[string]bool{}
	t := now()
	var out []outboxRow
	for _, c := range clientIDs {
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, outboxRow{Realm: s.realm, Kind: DeliverLogout, ClientID: c, Subject: userID,
			NextAt: t, CreatedAt: t, ExpiresAt: t + int64(LogoutValidFor.Seconds())})
	}
	if len(out) == 0 {
		return nil
	}
	return tx.Create(&out).Error
}

// logoutUser queues the logouts for the end of all of a user's sessions and grants: one for
// each recorded session, and one for the user at each client they had a grant or a
// recorded session with. limitClient, if set, limits both to that client.
func (s *Store) logoutUser(tx *gorm.DB, userID, limitClient string) error {
	var clients []string
	q := tx.Model(&Grant{}).Distinct("client_id").Where("user_id = ? AND realm = ? AND revoked_at IS NULL", userID, s.realm)
	r := tx.Model(&rpSession{}).Distinct("client_id").Where("user_id = ? AND realm = ?", userID, s.realm)
	if limitClient != "" {
		q, r = q.Where("client_id = ?", limitClient), r.Where("client_id = ?", limitClient)
	}
	if err := q.Pluck("client_id", &clients).Error; err != nil {
		return err
	}
	var rpClients []string
	if err := r.Pluck("client_id", &rpClients).Error; err != nil {
		return err
	}
	where, args := "user_id = ?", []any{userID}
	if limitClient != "" {
		where, args = "user_id = ? AND client_id = ?", []any{userID, limitClient}
	}
	if err := s.queueSessionLogouts(tx, where, args...); err != nil {
		return err
	}
	return s.queueUserLogouts(tx, userID, append(clients, rpClients...))
}

// ---- the notification outbox ---------------------------------------------------------------

// Delivery is one queued notification to a client.
type Delivery struct {
	ID       int64
	Kind     string
	ClientID string
	Subject  string // a logout's sub
	SID      string // a logout's sid, if it is for one session
	Body     []byte // a ping's sealed body
	Attempts int
	// CreatedAt and ExpiresAt bound the retries.
	CreatedAt int64
	ExpiresAt int64
	Claim     string
}

// EnqueueDelivery queues a notification worth delivering until validFor has passed.
func (s *Store) EnqueueDelivery(ctx context.Context, d *Delivery, validFor time.Duration) error {
	t := now()
	return s.q(ctx).Create(&outboxRow{Realm: s.realm, Kind: d.Kind, ClientID: d.ClientID, Subject: d.Subject, SID: d.SID, Body: d.Body,
		NextAt: t, CreatedAt: t, ExpiresAt: t + int64(validFor.Seconds())}).Error
}

// ClaimDeliveries claims up to limit notifications that are due, for lease. A claim is a
// compare-and-set, so of several instances that pick the same row one wins; a worker that
// dies mid-delivery loses it when the lease runs out. A claim counts as an attempt.
func (s *Store) ClaimDeliveries(ctx context.Context, lease time.Duration, limit int) ([]*Delivery, error) {
	t := now()
	var ids []int64
	err := s.q(ctx).Model(&outboxRow{}).Where("realm = ? AND next_at <= ? AND claimed_until <= ?", s.realm, t, t).
		Order("id").Limit(limit).Pluck("id", &ids).Error
	if err != nil {
		return nil, err
	}
	var out []*Delivery
	for _, id := range ids {
		claim := NewSecret()
		res := s.q(ctx).Model(&outboxRow{}).Where("id = ? AND claimed_until <= ? AND next_at <= ?", id, t, t).
			Updates(map[string]any{"claimed_until": t + int64(lease.Seconds()), "claim": claim, "attempts": gorm.Expr("attempts + 1")})
		if res.Error != nil {
			return out, res.Error
		}
		if res.RowsAffected == 0 {
			continue
		}
		var row outboxRow
		if err := s.q(ctx).Take(&row, "id = ?", id).Error; err != nil {
			return out, notFound(err)
		}
		out = append(out, &Delivery{ID: row.ID, Kind: row.Kind, ClientID: row.ClientID, Subject: row.Subject, SID: row.SID, Body: row.Body,
			Attempts: row.Attempts, CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt, Claim: row.Claim})
	}
	return out, nil
}

// FinishDelivery removes a notification that was delivered or given up, if the claim is
// still the caller's.
func (s *Store) FinishDelivery(ctx context.Context, d *Delivery) error {
	return s.q(ctx).Where("id = ? AND claim = ?", d.ID, d.Claim).Delete(&outboxRow{}).Error
}

// RetryDelivery releases a notification that failed, to be tried again after delay.
func (s *Store) RetryDelivery(ctx context.Context, d *Delivery, delay time.Duration) error {
	return s.q(ctx).Model(&outboxRow{}).Where("id = ? AND claim = ?", d.ID, d.Claim).
		Updates(map[string]any{"claimed_until": 0, "claim": "", "next_at": now() + int64(delay.Seconds())}).Error
}

// PendingDeliveries counts the realm's notifications still queued.
func (s *Store) PendingDeliveries(ctx context.Context) (int64, error) {
	var n int64
	return n, s.q(ctx).Model(&outboxRow{}).Where("realm = ?", s.realm).Count(&n).Error
}
