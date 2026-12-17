package store

import (
	"context"
	"crypto/rand"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Device authorization (RFC 8628).

// UserCodeAlphabet is the user code's characters: consonants only (RFC 8628 §6.1), so a
// code is easy to read and type, can't spell words, and has no 0/O or 1/I to confuse.
const UserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// userCodeLength gives 20^8 (about 2^34.6) codes. Guessing is limited by the server's rate
// limits and the codes' short life.
const userCodeLength = 8

// Device code states.
const (
	DevicePending  = "pending"
	DeviceApproved = "approved"
	DeviceDenied   = "denied"
)

func newUserCode() string {
	b := make([]byte, 0, userCodeLength)
	buf := make([]byte, 16)
	for len(b) < userCodeLength {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		for _, x := range buf {
			// Rejection sampling: 240 is the largest multiple of 20 below 256.
			if x < 240 && len(b) < userCodeLength {
				b = append(b, UserCodeAlphabet[x%20])
			}
		}
	}
	return string(b)
}

// FormatUserCode shows a user code as two groups of four: BCDF-GHJK.
func FormatUserCode(code string) string {
	if len(code) != userCodeLength {
		return code
	}
	return code[:4] + "-" + code[4:]
}

// NormalizeUserCode turns what someone typed into a user code: case and separators are
// ignored. It returns "" if the result can't be a user code.
func NormalizeUserCode(typed string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch {
		case r == '-' || r == ' ' || r == '\t':
		case r < 128 && strings.ContainsRune(UserCodeAlphabet, r):
			b.WriteRune(r)
		default:
			return ""
		}
		if b.Len() > userCodeLength {
			return ""
		}
	}
	if b.Len() != userCodeLength {
		return ""
	}
	return b.String()
}

func (s *Store) userCodeHash(code string) string { return Hash(s.realm + "\x00" + code) }

// CreateDeviceCode stores a new device authorization and returns its device code and user
// code (unformatted).
func (s *Store) CreateDeviceCode(ctx context.Context, d *DeviceCode, ttl time.Duration) (deviceCode, userCode string, err error) {
	t := now()
	for range 5 {
		deviceCode, userCode = NewSecret(), newUserCode()
		row := *d
		row.DeviceHash, row.UserCodeHash, row.Realm = Hash(deviceCode), s.userCodeHash(userCode), s.realm
		row.CreatedAt, row.ExpiresAt, row.Status = t, t+int64(ttl.Seconds()), DevicePending
		if row.Scopes == nil {
			row.Scopes = []string{}
		}
		if err = s.q(ctx).Create(&row).Error; !isUnique(err) {
			break // (a user code in use, even an expired one kept for a day: draw again)
		}
	}
	if err != nil {
		return "", "", err
	}
	return deviceCode, userCode, nil
}

// PendingDeviceByUserCode finds the device authorization, still waiting for the user, that
// a user code (normalized) belongs to.
func (s *Store) PendingDeviceByUserCode(ctx context.Context, userCode string) (*DeviceCode, error) {
	var d DeviceCode
	err := s.q(ctx).Take(&d, "user_code_hash = ? AND realm = ? AND status = ? AND expires_at > ?", s.userCodeHash(userCode), s.realm, DevicePending, now()).Error
	if err != nil {
		return nil, notFound(err)
	}
	return &d, nil
}

// PendingDevice finds a device authorization still waiting for the user by its hash.
func (s *Store) PendingDevice(ctx context.Context, deviceHash string) (*DeviceCode, error) {
	var d DeviceCode
	err := s.q(ctx).Take(&d, "device_hash = ? AND realm = ? AND status = ? AND expires_at > ?", deviceHash, s.realm, DevicePending, now()).Error
	if err != nil {
		return nil, notFound(err)
	}
	return &d, nil
}

// DeviceByCode finds a device authorization by its device code, whatever its state.
func (s *Store) DeviceByCode(ctx context.Context, deviceCode string) (*DeviceCode, error) {
	var d DeviceCode
	if err := s.q(ctx).Take(&d, "device_hash = ? AND realm = ?", Hash(deviceCode), s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &d, nil
}

// DeviceDecision is the user's answer to a device authorization.
type DeviceDecision struct {
	Approve     bool
	UserID      string
	SessionHash string
	AuthTime    int64
	AMR         string
}

// DecideDevice records the user's decision on a pending device authorization. It reports
// false if the authorization was no longer pending (decided already, or expired).
func (s *Store) DecideDevice(ctx context.Context, deviceHash string, d DeviceDecision) (bool, error) {
	set := map[string]any{"status": DeviceDenied, "user_id": d.UserID}
	if d.Approve {
		set = map[string]any{"status": DeviceApproved, "user_id": d.UserID, "session_hash": d.SessionHash, "auth_time": d.AuthTime, "amr": d.AMR}
	}
	res := s.q(ctx).Model(&DeviceCode{}).Where("device_hash = ? AND realm = ? AND status = ? AND expires_at > ?", deviceHash, s.realm, DevicePending, now()).Updates(set)
	return res.RowsAffected > 0, res.Error
}

// PollDevice records a poll of the token endpoint. A poll sooner than the interval
// after the last one is too fast: the interval grows by 5 seconds (RFC 8628 §3.5) and
// slowDown is true.
func (s *Store) PollDevice(ctx context.Context, deviceHash string) (slowDown bool, err error) {
	return s.poll(ctx, "device_codes", "device_hash", deviceHash)
}

// poll records a poll of a request the user approves elsewhere (a device authorization, a
// CIBA request): table's row whose keyCol is key, with last_polled_at and interval_seconds.
func (s *Store) poll(ctx context.Context, table, keyCol, key string) (slowDown bool, err error) {
	err = s.tx(ctx, func(tx *gorm.DB) error {
		slowDown = false
		var row struct {
			LastPolledAt int64 `gorm:"column:last_polled_at"`
			Interval     int64 `gorm:"column:interval_seconds"`
		}
		if err := tx.Table(table).Select("last_polled_at, interval_seconds").Where(keyCol+" = ? AND realm = ?", key, s.realm).Take(&row).Error; err != nil {
			return notFound(err)
		}
		t := now()
		set := map[string]any{"last_polled_at": t}
		if row.LastPolledAt != 0 && t-row.LastPolledAt < row.Interval {
			slowDown = true
			set["interval_seconds"] = min(row.Interval+5, 60)
		}
		return tx.Table(table).Where(keyCol+" = ? AND realm = ?", key, s.realm).Updates(set).Error
	})
	return slowDown, err
}

// RedeemDevice atomically marks an approved device authorization used and creates the
// grant and first refresh token. It returns ErrNotFound if it was already used.
func (s *Store) RedeemDevice(ctx context.Context, d *DeviceCode, dpopJKT string, absolute, sliding time.Duration) (*Grant, string, error) {
	g := s.newGrant(d.ClientID, d.UserID, d.Resource, d.Scopes, d.AuthTime, d.AMR, dpopJKT, absolute)
	refresh, err := s.redeemApproved(ctx, "device_codes", "device_hash", d.DeviceHash, g, sliding)
	return g, refresh, err
}

func (s *Store) newGrant(clientID, userID, resource string, scopes []string, authTime int64, amr, dpopJKT string, absolute time.Duration) *Grant {
	t := now()
	return &Grant{ID: NewID(), Realm: s.realm, ClientID: clientID, UserID: userID, Resource: resource, Scopes: scopes, AuthTime: authTime, AMR: amr,
		CreatedAt: t, LastUsedAt: t, AbsoluteExpiresAt: t + int64(absolute.Seconds()), DPoPJKT: dpopJKT}
}

// redeemApproved marks table's approved, unused row whose keyCol is key used, and creates
// grant g and its first refresh token. It returns ErrNotFound if the row was already used.
func (s *Store) redeemApproved(ctx context.Context, table, keyCol, key string, g *Grant, sliding time.Duration) (string, error) {
	refresh := NewSecret()
	err := s.tx(ctx, func(tx *gorm.DB) error {
		res := tx.Table(table).Where(keyCol+" = ? AND realm = ? AND status = ? AND used_at IS NULL", key, s.realm, DeviceApproved).
			Updates(map[string]any{"used_at": now(), "grant_id": g.ID})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		if err := tx.Omit(clause.Associations).Create(g).Error; err != nil {
			return err
		}
		return insertRefresh(tx, refresh, g, sliding)
	})
	return refresh, err
}
