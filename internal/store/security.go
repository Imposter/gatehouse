package store

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ---- login throttling ---------------------------------------------------------------------

// Attempt is the result of reserving a password or second-factor guess.
type Attempt struct {
	Allowed bool
	// AccountLocked is set when this request found the account-wide limit reached and
	// started the lock (so the owner can be told once).
	AccountLocked bool
	// SourceLocked is set when this request found the source network's limit reached and
	// started that lock.
	SourceLocked bool
}

// Throttle kinds: password guesses and second-factor codes are counted apart, so the
// small code budget can't be spent from many networks.
const (
	ThrottlePassword = ""
	ThrottleCode     = "code:"
)

// knownSourceTTL is how long a network stays known after a sign-in from it, and
// maxKnownSources how many an account keeps (the most recent).
const (
	knownSourceTTL  = 90 * 86400
	maxKnownSources = 5
)

func saveThrottle(tx *gorm.DB, r *loginThrottle, update ...string) error {
	return tx.Omit(clause.Associations).Clauses(upsert([]string{"user_id", "source"}, update...)).Create(r).Error
}

// ReserveAttempt counts a guess against userID before it is checked: once per source
// network (perSource) and once for the whole account (perAccount, a ceiling for guesses
// spread over many networks). A count includes guesses still being checked, and a right
// guess is given back when its sign-in completes (SignedInFrom). A request that finds a
// count at its limit starts the lock and is refused, so the guesses that reached the limit
// were all checked, and a right one among them never locks anything.
//
// For passwords, the account-wide lock doesn't apply to a network the user has signed in
// from recently, so strangers elsewhere can't lock the owner out; second-factor codes get
// no such exception (whoever is guessing has the password, and may have signed in from
// those networks). Counting first and in one transaction means concurrent guesses can't all
// slip in before the first failure is recorded. Counts older than one lock period are
// forgotten; RecordFailure keeps the day's count for alerts.
func (s *Store) ReserveAttempt(ctx context.Context, userID, kind, source string, perSource, perAccount int, lock time.Duration) (Attempt, error) {
	var a Attempt
	err := s.txAccount(ctx, userID, func(tx *gorm.DB) error {
		a = Attempt{}
		t := now()
		knownSource := false
		if kind == ThrottlePassword {
			var err error
			if knownSource, err = exists(tx.Model(&loginSource{}).Where("user_id = ? AND source = ? AND last_ok_at > ?", userID, source, t-knownSourceTTL)); err != nil {
				return err
			}
		}
		type row struct {
			loginThrottle
			max  int
			skip bool // the account-wide lock, which a known network passes
		}
		lockS := int64(lock.Seconds())
		rows := []*row{
			{loginThrottle: loginThrottle{UserID: userID, Source: kind + source}, max: perSource},
			{loginThrottle: loginThrottle{UserID: userID, Source: kind + "*"}, max: perAccount},
		}
		save := func(r *row) error {
			r.UpdatedAt = t
			return saveThrottle(tx, &r.loginThrottle, "failed_count", "locked_until", "updated_at")
		}
		for _, r := range rows {
			var cur loginThrottle
			err := tx.Take(&cur, "user_id = ? AND source = ?", userID, r.Source).Error
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			r.FailedCount, r.LockedUntil, r.UpdatedAt = cur.FailedCount, cur.LockedUntil, cur.UpdatedAt
			known := knownSource && r.Source == kind+"*"
			switch {
			case r.LockedUntil > t && known:
				r.skip = true
			case r.LockedUntil > t:
				return nil // locked: not allowed
			case r.LockedUntil != 0 || r.UpdatedAt < t-lockS:
				r.FailedCount, r.LockedUntil = 0, 0 // an expired lock, or old guesses: start a fresh count
			}
			if !r.skip && r.FailedCount >= r.max {
				if known {
					r.skip = true // the account is paused for everyone else; this network goes on
				}
				r.LockedUntil, r.FailedCount = t+lockS, 0
				if r.Source == kind+"*" {
					a.AccountLocked = true
				} else {
					a.SourceLocked = true
				}
				if err := save(r); err != nil {
					return err
				}
				if !known {
					return nil // this request found the limit reached: refused
				}
			}
		}
		for _, r := range rows {
			if r.skip {
				continue
			}
			r.FailedCount++
			if err := save(r); err != nil {
				return err
			}
		}
		a.Allowed = true
		return nil
	})
	return a, err
}

// RecordFailure counts a wrong guess in the account's day window (a fixed 24 hours from the
// first failure) and reports whether this one reached alertAt for the first time in the
// window: guessing slow enough never to lock still gets the owner told, once a day.
func (s *Store) RecordFailure(ctx context.Context, userID, kind string, alertAt int) (alert bool, err error) {
	err = s.txAccount(ctx, userID, func(tx *gorm.DB) error {
		alert = false
		t := now()
		var r loginThrottle
		err := tx.Take(&r, "user_id = ? AND source = ?", userID, kind+"day").Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		r.UserID, r.Source = userID, kind+"day"
		if r.LockedUntil <= t { // (locked_until holds the window's end for a day row)
			r.FailedCount, r.LockedUntil, r.Alerted = 0, t+86400, false
		}
		r.FailedCount++
		if r.FailedCount >= alertAt && !r.Alerted {
			alert, r.Alerted = true, true
		}
		r.UpdatedAt = t
		// (A zero count or false alerted is left out of the insert for its column default,
		// which excluded.* then carries into the update just the same.)
		return saveThrottle(tx, &r, "failed_count", "locked_until", "updated_at", "alerted")
	})
	return alert, err
}

// AttemptSucceeded clears all of a user's guess counters, after something only the owner
// can do (a reset from their inbox, a password change, an email confirmation).
func (s *Store) AttemptSucceeded(ctx context.Context, userID string) error {
	return s.txAccount(ctx, userID, func(tx *gorm.DB) error {
		return tx.Where("user_id = ?", userID).Delete(&loginThrottle{}).Error
	})
}

// ---- account lockout ----------------------------------------------------------------------

// lockoutRow is the login_throttle row of the account lockout (lockout.max_failures): its
// failed_count counts wrong passwords and codes in the window; locked_until is the window's
// end while counting, and the lock's end once the account is locked (alerted set).
const lockoutRow = "lockout"

// LockedOut returns when the account's lockout ends, or 0 when it isn't locked.
func (s *Store) LockedOut(ctx context.Context, userID string) (int64, error) {
	var r loginThrottle
	err := s.q(ctx).Take(&r, "user_id = ? AND source = ?", userID, lockoutRow).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if r.Alerted && r.LockedUntil > now() {
		return r.LockedUntil, nil
	}
	return 0, nil
}

// RecordLockoutFailure counts a wrong password or code toward the lockout. The window starts
// at the first failure; the failure that makes max within it locks the account for lock,
// and lockedUntil (otherwise 0) says so, once. Failures while locked aren't counted: they
// were refused before being checked.
func (s *Store) RecordLockoutFailure(ctx context.Context, userID string, max int, window, lock time.Duration) (lockedUntil int64, err error) {
	err = s.txAccount(ctx, userID, func(tx *gorm.DB) error {
		lockedUntil = 0
		t := now()
		var r loginThrottle
		err := tx.Take(&r, "user_id = ? AND source = ?", userID, lockoutRow).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		r.UserID, r.Source = userID, lockoutRow
		switch {
		case r.Alerted && r.LockedUntil > t:
			return nil // locked already
		case r.Alerted || r.LockedUntil <= t:
			r.FailedCount, r.LockedUntil, r.Alerted = 0, t+int64(window.Seconds()), false // a new window
		}
		r.FailedCount++
		if r.FailedCount >= max {
			r.FailedCount, r.LockedUntil, r.Alerted = 0, t+int64(lock.Seconds()), true
			lockedUntil = r.LockedUntil
		}
		r.UpdatedAt = t
		return saveThrottle(tx, &r, "failed_count", "locked_until", "updated_at", "alerted")
	})
	return lockedUntil, err
}

// UnlockAccount ends the account's lockout and clears every guess counter (the per-network
// pauses too), for an admin. ErrNotFound when the realm has no such user.
func (s *Store) UnlockAccount(ctx context.Context, userID string) error {
	if _, err := s.User(ctx, userID); err != nil {
		return err
	}
	return s.AttemptSucceeded(ctx, userID)
}

// SignedInFrom records a completed sign-in from source: its own guess counters are cleared
// and the network becomes known (the account keeps its maxKnownSources most recent). The
// guesses this sign-in itself reserved (a right password, a right code) are taken back from
// the account-wide counts; other counters stay, so an attacker's guesses aren't forgiven
// whenever the owner signs in.
func (s *Store) SignedInFrom(ctx context.Context, userID, source string, usedPassword, usedCode bool) error {
	return s.txAccount(ctx, userID, func(tx *gorm.DB) error {
		t := now()
		if err := tx.Where("user_id = ? AND source IN ?", userID, []string{ThrottlePassword + source, ThrottleCode + source}).Delete(&loginThrottle{}).Error; err != nil {
			return err
		}
		for _, k := range []struct {
			kind string
			used bool
		}{{ThrottlePassword, usedPassword}, {ThrottleCode, usedCode}} {
			if !k.used {
				continue
			}
			if err := tx.Model(&loginThrottle{}).Where("user_id = ? AND source = ? AND failed_count > 0 AND locked_until <= ?", userID, k.kind+"*", t).
				Update("failed_count", gorm.Expr("failed_count - 1")).Error; err != nil {
				return err
			}
		}
		if err := tx.Omit(clause.Associations).Clauses(upsert([]string{"user_id", "source"}, "last_ok_at")).
			Create(&loginSource{UserID: userID, Source: source, LastOKAt: t}).Error; err != nil {
			return err
		}
		keep := tx.Model(&loginSource{}).Select("source").Where("user_id = ?", userID).Order("last_ok_at DESC, source").Limit(maxKnownSources)
		return tx.Where("user_id = ? AND source NOT IN (?)", userID, keep).Delete(&loginSource{}).Error
	})
}

// ---- after a password reset ---------------------------------------------------------------

// RevokeUserGrants ends every app's access to the account: grants are revoked (their
// refresh tokens stop working), authorization codes not yet redeemed are spent, and
// remembered consents are forgotten, so the next authorization asks again. Known networks
// are forgotten too (see ReserveAttempt), and sign-ins waiting for their second step end.
//
// Every client the user had a grant or a session with is sent a back-channel logout.
func (s *Store) RevokeUserGrants(ctx context.Context, userID, reason string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		if err := s.logoutUser(tx, userID, ""); err != nil {
			return err
		}
		t := now()
		for _, err := range []func() error{
			func() error {
				return tx.Model(&Grant{}).Where("user_id = ? AND revoked_at IS NULL", userID).Updates(map[string]any{"revoked_at": t, "revoked_reason": reason}).Error
			},
			func() error {
				return tx.Model(&AuthCode{}).Where("user_id = ? AND used_at IS NULL", userID).Update("used_at", t).Error
			},
			func() error { return tx.Where("user_id = ?", userID).Delete(&consent{}).Error },
			// Networks signed in from with the old password are no longer the owner's.
			func() error { return tx.Where("user_id = ?", userID).Delete(&loginSource{}).Error },
			// Sign-ins that got past the old password and wait for their second step end.
			func() error {
				return tx.Model(&Interaction{}).Where("pending_user_id = ?", userID).Updates(map[string]any{"pending_user_id": "", "pending_amr": ""}).Error
			},
		} {
			if err := err(); err != nil {
				return err
			}
		}
		return nil
	})
}

// RemoveOtherSignIns deletes every way into the account except the password: passkeys,
// TOTP, recovery codes and linked providers. Used when a reset proves ownership of an
// address the account hadn't verified, so whatever someone else set up beforehand goes.
func (s *Store) RemoveOtherSignIns(ctx context.Context, userID string) error {
	if err := s.DeleteFactors(ctx, userID); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *gorm.DB) error {
		if err := queueRevocations(tx, "user_id = ?", userID); err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", userID).Delete(&Identity{}).Error; err != nil {
			return err
		}
		return tx.Model(&User{}).Where("id = ?", userID).Updates(map[string]any{"upstream": "local", "upstream_sub": gorm.Expr("id")}).Error
	})
}

// ---- dynamic client registration ----------------------------------------------------------

var ErrFull = errors.New("store: limit reached")

// DCR limits. A network (an IPv6 /64 or IPv4 address) may hold dcrUnusedPerSource clients
// that haven't completed an authorization yet, its wider allocation (an IPv6 /48)
// dcrUnusedPerWide, and unused clients together at most half the table, so they can never
// crowd out clients in use. A new client is safe from eviction for dcrGrace, time to
// finish its first sign-in.
const (
	dcrUnusedPerSource = 5
	dcrUnusedPerWide   = 10
	dcrGrace           = 30 * 60
)

// CreateDCRClientCapped registers a client from source (and its wider network wide),
// keeping at most limit. Where a limit is reached, an unused client makes room:
//   - at a network's own limit, that network's oldest unused client past its grace;
//   - at the unused or total limit, the oldest unused client past its grace, the
//     registrant's own first.
//
// A client inside its grace is never evicted: ErrFull when nothing can make room. So these
// limits protect the database, not availability: someone with enough networks can keep
// the unused half full. Everything runs in one transaction.
func (s *Store) CreateDCRClientCapped(ctx context.Context, c *DCRClient, limit int, source, wide string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		t := now()
		count := func(where string, args ...any) (int, error) {
			var n int64
			q := tx.Model(&DCRClient{}).Where("realm = ?", s.realm)
			if where != "" {
				q = q.Where(where, args...)
			}
			err := q.Count(&n).Error
			return int(n), err
		}
		// evict removes the first unused client past its grace that matches, in order.
		evict := func(where string, args []any, first *clause.Expr) (bool, error) {
			oldest := tx.Model(&DCRClient{}).Select("client_id").Where("realm = ? AND used_at IS NULL AND created_at < ?", s.realm, t-dcrGrace)
			if where != "" {
				oldest = oldest.Where(where, args...)
			}
			if first != nil {
				// The whole ordering as one clause.OrderBy expression: Order drops a bare
				// clause.Expr without an error, and a later Order call replaces an expression.
				oldest = oldest.Order(clause.OrderBy{Expression: clause.Expr{SQL: first.SQL + ", created_at, client_id", Vars: first.Vars}})
			} else {
				oldest = oldest.Order("created_at").Order("client_id")
			}
			oldest = oldest.Limit(1)
			var id string
			if err := oldest.Scan(&id).Error; err != nil {
				return false, err
			}
			if id == "" {
				return false, nil
			}
			res := tx.Where("client_id = ? AND realm = ?", id, s.realm).Delete(&DCRClient{})
			return res.RowsAffected > 0, res.Error
		}
		for _, lim := range []struct {
			col string
			key string
			max int
		}{{"source", source, dcrUnusedPerSource}, {"source_wide", wide, dcrUnusedPerWide}} {
			n, err := count("used_at IS NULL AND "+lim.col+" = ?", lim.key)
			if err != nil {
				return err
			}
			if n >= lim.max {
				ok, err := evict(lim.col+" = ?", []any{lim.key}, nil)
				if err != nil {
					return err
				}
				if !ok {
					return ErrFull
				}
			}
		}
		total, err := count("")
		if err != nil {
			return err
		}
		unused, err := count("used_at IS NULL")
		if err != nil {
			return err
		}
		if total >= limit || unused >= max(1, limit/2) {
			ok, err := evict("", nil, &clause.Expr{SQL: "CASE WHEN source = ? THEN 0 ELSE 1 END", Vars: []any{source}})
			if err != nil {
				return err
			}
			if !ok {
				return ErrFull
			}
		}
		row := *c
		row.Realm, row.CreatedAt, row.UsedAt, row.Source, row.SourceWide = s.realm, t, nil, source, wide
		return tx.Create(&row).Error
	})
}
