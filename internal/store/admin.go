package store

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"

	"gorm.io/gorm"
)

// What the admin console reads and changes beyond the rest of the store: users a page at a
// time with their factors, a user's lockout state, an admin's profile edits, and every
// session or grant of a user ended at once.

// User statuses a list can be filtered by.
const (
	UserActive     = "active"     // not disabled
	UserDisabled   = "disabled"   // disabled by an admin, a directory sync or SCIM
	UserLocked     = "locked"     // locked out (lockout.max_failures) right now
	UserUnverified = "unverified" // has an address that isn't confirmed
)

// UserFilter selects users for a page of the admin list.
type UserFilter struct {
	// Query matches a user ID or provider subject exactly, or part of an email or name.
	Query string
	// Status is one of UserActive, UserDisabled, UserLocked, UserUnverified (or "").
	Status string
	// Upstream: users who signed up with, or have linked, this provider ("local" for
	// password sign-ups).
	Upstream string
	Limit    int
	// Cursor is the NextCursor of the page before ("" for the first).
	Cursor string
}

// UserPage is a page of users, newest first.
type UserPage struct {
	Users []*User
	// NextCursor is the cursor of the next page, or "" after the last.
	NextCursor string
	// Total is how many users match the filter, on every page.
	Total int64
}

// ErrBadCursor: a cursor this store didn't make.
var ErrBadCursor = errors.New("invalid cursor")

// ErrBadStatus: an unknown status filter.
var ErrBadStatus = errors.New("invalid status")

// The cursor is the last user's created_at and ID: pages are keyed by (created_at, id),
// so users created while paging don't shift the pages after them.
func userCursor(u *User) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(u.CreatedAt, 10) + ":" + u.ID))
}

func parseUserCursor(c string) (int64, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, "", ErrBadCursor
	}
	ts, id, ok := strings.Cut(string(raw), ":")
	created, err := strconv.ParseInt(ts, 10, 64)
	if !ok || err != nil || id == "" {
		return 0, "", ErrBadCursor
	}
	return created, id, nil
}

// likeEscape makes s match itself in a LIKE pattern (with ESCAPE '\').
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// UsersPage lists the realm's users matching f, newest first, a page at a time.
func (s *Store) UsersPage(ctx context.Context, f UserFilter) (*UserPage, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	q := s.q(ctx).Model(&User{}).Where("realm = ?", s.realm)
	if f.Query != "" {
		like := "%" + likeEscape(strings.ToLower(strings.TrimSpace(f.Query))) + "%"
		q = q.Where(`id = ? OR upstream_sub = ? OR email LIKE ? ESCAPE '\' OR LOWER(name) LIKE ? ESCAPE '\'`, f.Query, f.Query, like, like)
	}
	switch f.Status {
	case "":
	case UserActive:
		q = q.Where("disabled = ?", false)
	case UserDisabled:
		q = q.Where("disabled = ?", true)
	case UserLocked:
		q = q.Where("EXISTS (SELECT 1 FROM login_throttle t WHERE t.user_id = users.id AND t.source = ? AND t.alerted = ? AND t.locked_until > ?)", lockoutRow, true, now())
	case UserUnverified:
		q = q.Where("email <> '' AND email_verified = ?", false)
	default:
		return nil, ErrBadStatus
	}
	if f.Upstream != "" {
		q = q.Where("upstream = ? OR EXISTS (SELECT 1 FROM identities i WHERE i.user_id = users.id AND i.upstream = ?)", f.Upstream, f.Upstream)
	}
	out := &UserPage{Users: []*User{}}
	if err := q.Session(&gorm.Session{}).Count(&out.Total).Error; err != nil {
		return nil, err
	}
	if f.Cursor != "" {
		created, id, err := parseUserCursor(f.Cursor)
		if err != nil {
			return nil, err
		}
		q = q.Where("created_at < ? OR (created_at = ? AND id < ?)", created, created, id)
	}
	// One more than the page, to tell whether there is a next one.
	if err := q.Order("created_at DESC, id DESC").Limit(f.Limit + 1).Find(&out.Users).Error; err != nil {
		return nil, err
	}
	if len(out.Users) > f.Limit {
		out.Users = out.Users[:f.Limit]
		out.NextCursor = userCursor(out.Users[f.Limit-1])
	}
	return out, nil
}

// UserFactors is a user's second factors and lockout, as the admin list shows them.
type UserFactors struct {
	TOTP     bool
	Passkeys int
	// LockedUntil is when the user's lockout ends (0: not locked).
	LockedUntil int64
}

// UsersFactors returns the factors and lockout of each of the users (every ID has an
// entry), in three queries whatever the number of users.
func (s *Store) UsersFactors(ctx context.Context, ids []string) (map[string]*UserFactors, error) {
	out := make(map[string]*UserFactors, len(ids))
	for _, id := range ids {
		out[id] = &UserFactors{}
	}
	if len(ids) == 0 {
		return out, nil
	}
	var totps []string
	if err := s.q(ctx).Model(&totp{}).Where("user_id IN ?", ids).Pluck("user_id", &totps).Error; err != nil {
		return nil, err
	}
	for _, id := range totps {
		out[id].TOTP = true
	}
	var keys []struct {
		UserID string
		N      int
	}
	if err := s.q(ctx).Model(&passkeyRow{}).Select("user_id, COUNT(*) AS n").Where("user_id IN ?", ids).Group("user_id").Scan(&keys).Error; err != nil {
		return nil, err
	}
	for _, k := range keys {
		out[k.UserID].Passkeys = k.N
	}
	var locks []loginThrottle
	if err := s.q(ctx).Where("user_id IN ? AND source = ? AND alerted = ? AND locked_until > ?", ids, lockoutRow, true, now()).Find(&locks).Error; err != nil {
		return nil, err
	}
	for _, l := range locks {
		out[l.UserID].LockedUntil = l.LockedUntil
	}
	return out, nil
}

// LockoutState is the account lockout of a user: when it ends (0: not locked), and while
// it isn't locked, the wrong passwords and codes counted in the current window.
func (s *Store) LockoutState(ctx context.Context, userID string) (lockedUntil int64, failures int, err error) {
	var r loginThrottle
	err = s.q(ctx).Take(&r, "user_id = ? AND source = ?", userID, lockoutRow).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	t := now()
	switch {
	case r.Alerted && r.LockedUntil > t:
		return r.LockedUntil, 0, nil
	case !r.Alerted && r.LockedUntil > t:
		return 0, r.FailedCount, nil
	}
	return 0, 0, nil
}

// UserChange is an admin's edit of a user's profile: each field is changed when set.
type UserChange struct {
	Name          *string
	Email         *string
	EmailVerified *bool
}

// UpdateUser applies an admin's edit to a user of the realm and returns the user as it is
// now. A new address is unconfirmed unless EmailVerified says otherwise. An address another
// account owns (confirmed, or with a password) is refused with ErrConflict, as for the
// user's own change. The profile is locked, so provider sign-ins don't overwrite the edit.
func (s *Store) UpdateUser(ctx context.Context, id string, c UserChange) (*User, error) {
	var u User
	err := s.tx(ctx, func(tx *gorm.DB) error {
		if err := tx.Take(&u, "id = ? AND realm = ?", id, s.realm).Error; err != nil {
			return notFound(err)
		}
		set := map[string]any{}
		if c.Name != nil && *c.Name != u.Name {
			set["name"], set["profile_locked"] = *c.Name, true
		}
		email, verified := u.Email, u.EmailVerified
		if c.Email != nil && normEmail(*c.Email) != u.Email {
			email, verified = normEmail(*c.Email), false
			set["email"], set["profile_locked"] = email, true
		}
		if c.EmailVerified != nil {
			verified = *c.EmailVerified
		}
		if verified != u.EmailVerified || set["email"] != nil {
			set["email_verified"] = verified
		}
		if set["email"] != nil || (verified && !u.EmailVerified) {
			for _, check := range []func(*gorm.DB, string, string, string) (bool, error){emailTaken, passwordElsewhere} {
				if taken, err := check(tx, s.realm, email, u.ID); err != nil || taken {
					if err == nil {
						err = ErrConflict
					}
					return err
				}
			}
		}
		if len(set) == 0 {
			return nil
		}
		if err := tx.Model(&User{}).Where("id = ? AND realm = ?", u.ID, s.realm).Updates(set).Error; err != nil {
			return err
		}
		return tx.Take(&u, "id = ?", u.ID).Error
	})
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// RevokeUserSessions ends every live session of a user of the realm, with a back-channel
// logout for each, and returns how many it ended.
func (s *Store) RevokeUserSessions(ctx context.Context, userID string) (int, error) {
	n := 0
	err := s.tx(ctx, func(tx *gorm.DB) error {
		var hashes []string
		if err := tx.Model(&Session{}).Where("user_id = ? AND realm = ? AND revoked_at IS NULL AND expires_at > ?", userID, s.realm, now()).Pluck("id_hash", &hashes).Error; err != nil {
			return err
		}
		n = len(hashes)
		if n == 0 {
			return nil
		}
		if err := tx.Model(&Session{}).Where("id_hash IN ?", hashes).Update("revoked_at", now()).Error; err != nil {
			return err
		}
		return s.queueSessionLogouts(tx, "session_hash IN ?", hashes)
	})
	return n, err
}

// CountActiveGrants counts a user's grants that are neither revoked nor expired.
func (s *Store) CountActiveGrants(ctx context.Context, userID string) (int64, error) {
	var n int64
	err := s.q(ctx).Model(&Grant{}).Where("user_id = ? AND realm = ? AND revoked_at IS NULL AND absolute_expires_at > ?", userID, s.realm, now()).Count(&n).Error
	return n, err
}

// CountClientGrants counts a client's grants that are neither revoked nor expired.
func (s *Store) CountClientGrants(ctx context.Context, clientID string) (int64, error) {
	var n int64
	err := s.q(ctx).Model(&Grant{}).Where("client_id = ? AND realm = ? AND revoked_at IS NULL AND absolute_expires_at > ?", clientID, s.realm, now()).Count(&n).Error
	return n, err
}

// UsersByID returns the realm's users with these IDs (missing ones are left out), in one
// query.
func (s *Store) UsersByID(ctx context.Context, ids []string) (map[string]*User, error) {
	out := make(map[string]*User, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	var users []*User
	if err := s.q(ctx).Where("realm = ? AND id IN ?", s.realm, ids).Find(&users).Error; err != nil {
		return nil, err
	}
	for _, u := range users {
		out[u.ID] = u
	}
	return out, nil
}

// CountAudit counts the realm's audit events named event since the time since (unix
// seconds), and how many different users they name.
func (s *Store) CountAudit(ctx context.Context, event string, since int64) (events, users int64, err error) {
	q := s.q(ctx).Model(&auditRow{}).Where("realm = ? AND event = ? AND ts >= ?", s.realm, event, since)
	if err := q.Session(&gorm.Session{}).Count(&events).Error; err != nil {
		return 0, 0, err
	}
	err = q.Where("user_id <> ''").Distinct("user_id").Count(&users).Error
	return events, users, err
}
