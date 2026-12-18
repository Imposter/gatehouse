package store

import (
	"context"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// LoginCode is a one-time code sent to an email address or a phone number: a sign-in code
// (with, for email, a sign-in link), a second step, or a code that confirms a phone number.
// Key says what it is for and binds it: "email:" and "mfa:" codes to one interaction (so
// to one browser), "phone:" codes to one account. CodeHash is the server's keyed hash of the
// code (a plain hash of six digits would be quick to reverse), LinkHash the SHA-256 of the
// link's token. UserID is empty when the address has no account: the code is stored all
// the same, so asking for one takes the same time, and it never works.
type LoginCode struct {
	Key           string `gorm:"column:key;primaryKey"`
	Realm         string `gorm:"column:realm;not null"`
	UserID        string `gorm:"column:user_id;not null;default:''"`
	Target        string `gorm:"column:target;not null;default:''"` // the address or number it went to
	CodeHash      string `gorm:"column:code_hash;not null"`
	LinkHash      string `gorm:"column:link_hash;not null;default:'';index:login_codes_link"`
	Attempts      int    `gorm:"column:attempts;not null;default:0"`
	CreatedAt     int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	ExpiresAt     int64  `gorm:"column:expires_at;not null;index:login_codes_expires"`
	LinkExpiresAt int64  `gorm:"column:link_expires_at;not null;default:0"`
	UsedAt        *int64 `gorm:"column:used_at"`
}

func (LoginCode) TableName() string { return "login_codes" }

// PutLoginCode stores a code (replacing any earlier one with its key, which stops working)
// for ttl, and its link for linkTTL.
func (s *Store) PutLoginCode(ctx context.Context, c *LoginCode, ttl, linkTTL time.Duration) error {
	t := now()
	row := *c
	row.Realm, row.Attempts, row.CreatedAt, row.ExpiresAt, row.UsedAt = s.realm, 0, t, t+int64(ttl.Seconds()), nil
	if row.LinkHash != "" {
		row.LinkExpiresAt = t + int64(linkTTL.Seconds())
	}
	return s.q(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"realm", "user_id", "target", "code_hash", "link_hash", "attempts", "created_at", "expires_at", "link_expires_at", "used_at"}),
	}).Create(&row).Error
}

// TryLoginCode counts one attempt at the code with this key, before it is checked, and
// returns it: ErrNotFound when there is none, it expired, was used, or has had maxAttempts
// already. Counting first, in one statement, means parallel guesses can't all get in.
func (s *Store) TryLoginCode(ctx context.Context, key string, maxAttempts int) (*LoginCode, error) {
	t := now()
	res := s.q(ctx).Model(&LoginCode{}).Where("key = ? AND realm = ? AND used_at IS NULL AND expires_at > ? AND attempts < ?", key, s.realm, t, maxAttempts).
		Update("attempts", gorm.Expr("attempts + 1"))
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, ErrNotFound
	}
	var c LoginCode
	if err := s.q(ctx).Take(&c, "key = ? AND realm = ?", key, s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	return &c, nil
}

// UseLoginCode marks the code used; false if it already was (or is gone).
func (s *Store) UseLoginCode(ctx context.Context, key string) (bool, error) {
	res := s.q(ctx).Model(&LoginCode{}).Where("key = ? AND realm = ? AND used_at IS NULL", key, s.realm).Update("used_at", now())
	return res.RowsAffected > 0, res.Error
}

// LoginCodeByLink finds the unused code whose sign-in link is still valid.
func (s *Store) LoginCodeByLink(ctx context.Context, linkHash string) (*LoginCode, error) {
	if linkHash == "" {
		return nil, ErrNotFound
	}
	var c LoginCode
	err := s.q(ctx).Take(&c, "link_hash = ? AND realm = ? AND used_at IS NULL AND link_expires_at > ?", linkHash, s.realm, now()).Error
	if err != nil {
		return nil, notFound(err)
	}
	return &c, nil
}

// PeekLoginCode returns the unused, unexpired code with this key, without counting an attempt.
func (s *Store) PeekLoginCode(ctx context.Context, key string) (*LoginCode, error) {
	var c LoginCode
	if err := s.q(ctx).Take(&c, "key = ? AND realm = ? AND used_at IS NULL AND expires_at > ?", key, s.realm, now()).Error; err != nil {
		return nil, notFound(err)
	}
	return &c, nil
}

// DeleteLoginCode forgets the code with this key.
func (s *Store) DeleteLoginCode(ctx context.Context, key string) error {
	return s.q(ctx).Where("key = ? AND realm = ?", key, s.realm).Delete(&LoginCode{}).Error
}

// PendingInteractionByHash returns a live, unfinished interaction by its stored hash (for a
// sign-in link, which names the interaction it was sent for).
func (s *Store) PendingInteractionByHash(ctx context.Context, idHash string) (*Interaction, error) {
	return s.interaction(ctx, "id_hash = ? AND completed_at IS NULL AND expires_at > ?", idHash, now())
}

// UserByVerifiedEmail finds the enabled account whose confirmed address this is.
func (s *Store) UserByVerifiedEmail(ctx context.Context, email string) (*User, error) {
	var u User
	err := s.q(ctx).Where("realm = ? AND email = ? AND email_verified = ? AND disabled = ?", s.realm, normEmail(email), true, false).
		Order("created_at").Take(&u).Error
	if err != nil {
		return nil, notFound(err)
	}
	return &u, nil
}
