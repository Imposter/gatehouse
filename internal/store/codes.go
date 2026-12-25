package store

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// LoginCode is a one-time code sent to an email address or a phone number: a sign-in code
// (with, for email, a sign-in link), a second step, or a code that confirms a phone number.
// Key says what it is for and binds it: "email:" and "mfa:" codes to one interaction (so
// to one browser), "phone:" codes to one account. CodeHash is the server's keyed hash of the
// code (a plain hash of six digits would be quick to reverse), LinkHash the SHA-256 of the
// link's token. UserID is empty when the address has no account: with Signup the code went to
// someone new, whose account is made once it is right; without it nothing was sent, and the
// code is stored all the same (so asking takes the same time) but never works.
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
	Signup        bool   `gorm:"column:signup;not null;default:false"`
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
		DoUpdates: clause.AssignmentColumns([]string{"realm", "user_id", "target", "code_hash", "link_hash", "attempts", "created_at", "expires_at", "link_expires_at", "used_at", "signup"}),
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

// ---- signing up with a code ----------------------------------------------------------------

// EmailSignup is what proving an address (with a code or link sent to it) came to: the
// account it signs in to, and how that account came about.
type EmailSignup struct {
	User *User
	// Created: a new account. Claimed: one an admin had made for the address (an invitation)
	// and nobody had used. Neither: the address had a confirmed account by now.
	Created, Claimed bool
	// Dropped are never-used password sign-ups for the address, deleted: whoever made them
	// never proved it was theirs.
	Dropped []string
}

// neverUsed picks accounts nobody can have been in: made here, address never confirmed,
// never signed in, and nothing attached. Prune removes the same ones once they are old.
func neverUsed(q *gorm.DB) *gorm.DB {
	return q.Where(`upstream = 'local' AND email_verified = ? AND last_login_at = 0
		AND NOT EXISTS (SELECT 1 FROM identities i WHERE i.user_id = users.id)
		AND NOT EXISTS (SELECT 1 FROM sessions x WHERE x.user_id = users.id)
		AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.user_id = users.id)
		AND NOT EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = users.id)`, false)
}

// addressHeld reports whether an account keeps the address from being signed up with,
// whoever proves it: one that has confirmed it, one an admin disabled, or one an identity
// provider provisioned (which decides how it signs in).
func addressHeld(tx *gorm.DB, realm, email string) (bool, error) {
	return exists(tx.Model(&User{}).Where(`realm = ? AND email = ? AND (email_verified = ? OR disabled = ?
		OR EXISTS (SELECT 1 FROM scim_users p WHERE p.user_id = users.id))`, realm, email, true, true))
}

// CanSignUpWithEmail reports whether proving the address would sign someone new up (see
// SignUpWithEmail). Accounts that never confirmed the address don't stand in the way.
func (s *Store) CanSignUpWithEmail(ctx context.Context, email string) (bool, error) {
	held, err := addressHeld(s.q(ctx), s.realm, normEmail(email))
	return !held && err == nil, err
}

// SignUpWithEmail signs up whoever has just proved that the address is theirs: a new
// account with the address confirmed and no password. ErrConflict when the address is held
// by a disabled or provisioned account.
//
// Other people may have used the address before, without proving it. An invitation is meant
// for the address's owner, so its account (with the roles and groups it was given) becomes
// theirs. A password sign-up is somebody's claim: a never-used one is deleted, and one in
// use (require_verified_email off) stays a separate account, so neither the owner nor the
// other person ends up in an account the other prepared.
func (s *Store) SignUpWithEmail(ctx context.Context, email string) (*EmailSignup, error) {
	email = normEmail(email)
	var out EmailSignup
	var id string
	err := s.tx(ctx, func(tx *gorm.DB) error {
		out, id = EmailSignup{}, ""
		var confirmed User
		err := tx.Where("realm = ? AND email = ? AND email_verified = ? AND disabled = ?", s.realm, email, true, false).Order("created_at").Take(&confirmed).Error
		if err == nil {
			id = confirmed.ID
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if held, err := addressHeld(tx, s.realm, email); err != nil || held {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		var unused []User
		if err := neverUsed(tx.Where("realm = ? AND email = ?", s.realm, email)).Order("created_at").Find(&unused).Error; err != nil {
			return err
		}
		for _, u := range unused {
			signup, err := exists(tx.Model(&password{}).Where("user_id = ?", u.ID))
			if err != nil {
				return err
			}
			switch {
			case signup:
				if err := deleteUserRows(tx, u.ID); err != nil {
					return err
				}
				if err := tx.Where("id = ?", u.ID).Delete(&User{}).Error; err != nil {
					return err
				}
				out.Dropped = append(out.Dropped, u.ID)
			case id == "":
				id, out.Claimed = u.ID, true
				if err := tx.Model(&User{}).Where("id = ?", id).Updates(map[string]any{"email_verified": true, "last_login_at": now()}).Error; err != nil {
					return err
				}
				// Its links (the invitation, which an admin may hold) have served their purpose.
				if err := tx.Model(&emailToken{}).Where("user_id = ? AND used_at IS NULL", id).Update("used_at", now()).Error; err != nil {
					return err
				}
			}
		}
		if id != "" {
			return nil
		}
		id, out.Created = NewID(), true
		return tx.Create(&User{ID: id, Realm: s.realm, Upstream: "local", UpstreamSub: id, Email: email, EmailVerified: true, CreatedAt: now(), LastLoginAt: now(), ProfileLocked: true}).Error
	})
	if err != nil {
		return nil, err
	}
	out.User, err = s.User(ctx, id)
	return &out, err
}
