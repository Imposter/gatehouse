package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrConflict means the change would clash with another account (an email or a linked
// sign-in that already belongs to someone else).
var ErrConflict = errors.New("conflict")

// ---- identities (upstream sign-ins) --------------------------------------------------------

// Profile is what an upstream provider says about the person signing in.
type Profile struct {
	Upstream, Subject, Email, Name, Picture string
	EmailVerified                           bool
	// Claims are the provider's claims the configuration keeps (see KeepClaims), a JSON
	// object or "": they replace the identity's at each sign-in.
	Claims string
}

// LoginIdentity records a sign-in through an upstream provider and returns the user it
// belongs to, creating the user on first sign-in. The user's profile follows the provider
// only for the identity the account was created with, and only until the user edits it.
// A provider identity is never matched to an existing account by email: linking is
// explicit (LinkIdentity), so an address someone controls at one provider can't take over
// an account created elsewhere.
func (s *Store) LoginIdentity(ctx context.Context, p *Profile) (*User, error) {
	u, _, err := s.LoginIdentityCreated(ctx, p)
	return u, err
}

// LoginIdentityCreated is LoginIdentity, and also reports whether the sign-in created the
// user.
//
// Most sign-ins need no SERIALIZABLE transaction on PostgreSQL, and there it would make
// sign-ins of different users cancel each other as serialization conflicts (their reads and
// writes share index pages). A first sign-in only inserts rows the unique indexes on
// (realm, upstream, upstream_sub) keep single, and a later one only writes its own
// account's rows, so both run at READ COMMITTED, the later one under the account's lock
// (txAccount). Only a sign-in that would move the account to another address reads other
// accounts (emailVerifiedElsewhere) before it writes, and that one alone runs SERIALIZABLE.
func (s *Store) LoginIdentityCreated(ctx context.Context, p *Profile) (*User, bool, error) {
	userID, created, ok, err := s.loginIdentityFast(ctx, p)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		if userID, created, err = s.loginIdentitySerializable(ctx, p); err != nil {
			return nil, false, err
		}
	}
	u, err := s.User(ctx, userID)
	return u, created, err
}

// loginIdentityFast is LoginIdentityCreated without SERIALIZABLE. ok is false, with nothing
// written, when the sign-in needs loginIdentitySerializable: the address changes, or the
// identity was created or moved by another request at the same moment.
func (s *Store) loginIdentityFast(ctx context.Context, p *Profile) (userID string, created, ok bool, err error) {
	var id Identity
	err = s.q(ctx).Take(&id, "realm = ? AND upstream = ? AND upstream_sub = ?", s.realm, p.Upstream, p.Subject).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		userID = NewID()
		err = s.txReadCommitted(ctx, func(tx *gorm.DB) error { return s.createIdentityUser(tx, userID, p, now()) })
		if isUnique(err) { // created by another sign-in just now
			return "", false, false, nil
		}
		return userID, true, err == nil, err
	}
	if err != nil {
		return "", false, false, err
	}
	err = s.txAccount(ctx, id.UserID, func(tx *gorm.DB) error {
		ok = false
		var cur Identity
		if err := tx.Take(&cur, "realm = ? AND upstream = ? AND upstream_sub = ?", s.realm, p.Upstream, p.Subject).Error; err != nil || cur.UserID != id.UserID {
			return ignoreNotFound(err)
		}
		var u User
		if err := tx.Take(&u, "id = ?", cur.UserID).Error; err != nil {
			return ignoreNotFound(err)
		}
		if profileFollows(&u, p) && normEmail(p.Email) != normEmail(u.Email) {
			return nil // the address changes: that takes the serializable check
		}
		ok = true
		return recordSignIn(tx, &cur, &u, p, p.Email, p.EmailVerified, now())
	})
	return id.UserID, false, ok, err
}

// loginIdentitySerializable is LoginIdentityCreated in one SERIALIZABLE transaction.
func (s *Store) loginIdentitySerializable(ctx context.Context, p *Profile) (string, bool, error) {
	var userID string
	var created bool
	err := s.txInsert(ctx, func(tx *gorm.DB) error {
		t := now()
		created = false
		var id Identity
		err := tx.Take(&id, "realm = ? AND upstream = ? AND upstream_sub = ?", s.realm, p.Upstream, p.Subject).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			userID, created = NewID(), true
			return s.createIdentityUser(tx, userID, p, t)
		case err != nil:
			return err
		}
		userID = id.UserID
		var u User
		if err := tx.Take(&u, "id = ?", userID).Error; err != nil {
			return err
		}
		// The email follows the provider unless another account has confirmed the address.
		// Then the account keeps its old address, but no longer as verified: the provider
		// has stopped vouching for it.
		email, verified := p.Email, p.EmailVerified
		if normEmail(email) == normEmail(u.Email) {
			// Unchanged at the provider: follow the provider, as at the first sign-in. That
			// another account has confirmed the same address since changes nothing here.
		} else if taken, err := emailVerifiedElsewhere(tx, s.realm, normEmail(email), userID); err != nil {
			return err
		} else if taken {
			email, verified = u.Email, false
		}
		return recordSignIn(tx, &id, &u, p, email, verified, t)
	})
	return userID, created, err
}

// createIdentityUser creates the user and identity of a first sign-in with a provider account.
func (s *Store) createIdentityUser(tx *gorm.DB, userID string, p *Profile, t int64) error {
	u := &User{ID: userID, Realm: s.realm, Upstream: p.Upstream, UpstreamSub: p.Subject, Email: p.Email, EmailVerified: p.EmailVerified, Name: p.Name, Picture: p.Picture, CreatedAt: t, LastLoginAt: t}
	if err := tx.Create(u).Error; err != nil {
		return err
	}
	return tx.Omit(clause.Associations).Create(&Identity{ID: NewID(), Realm: s.realm, UserID: userID, Upstream: p.Upstream, UpstreamSub: p.Subject, Email: p.Email, Claims: p.Claims, CreatedAt: t, LastLoginAt: t}).Error
}

// ignoreNotFound is nil for a missing row, and err otherwise.
func ignoreNotFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	return err
}

// profileFollows reports whether the user's profile follows this provider account: the one
// the account was created with, until the user edits the profile.
func profileFollows(u *User, p *Profile) bool {
	return u.Upstream == p.Upstream && u.UpstreamSub == p.Subject && !u.ProfileLocked
}

// recordSignIn writes a later sign-in with an identity: when it happened, the provider's
// latest details on the identity, and, where the profile follows the provider, its name,
// picture and the given address.
func recordSignIn(tx *gorm.DB, id *Identity, u *User, p *Profile, email string, verified bool, t int64) error {
	// Only what changed is written: rewriting indexed columns with the same values makes
	// concurrent sign-ins of different users conflict on PostgreSQL.
	idUpdate := map[string]any{"last_login_at": t}
	if id.Email != p.Email {
		idUpdate["email"] = p.Email
	}
	if id.Claims != p.Claims {
		idUpdate["claims"] = p.Claims
	}
	if err := tx.Model(&Identity{}).Where("id = ?", id.ID).Updates(idUpdate).Error; err != nil {
		return err
	}
	if err := tx.Model(&User{}).Where("id = ?", u.ID).Update("last_login_at", t).Error; err != nil {
		return err
	}
	if !profileFollows(u, p) || u.Email == email && u.EmailVerified == verified && u.Name == p.Name && u.Picture == p.Picture {
		return nil // the profile doesn't follow this provider, or nothing changed
	}
	return tx.Model(&User{}).Where("id = ? AND profile_locked = ?", u.ID, false).
		Updates(map[string]any{"email": email, "email_verified": verified, "name": p.Name, "picture": p.Picture}).Error
}

// LinkIdentity adds an upstream sign-in to an existing user. ErrConflict if that provider
// account already signs in to another user.
func (s *Store) LinkIdentity(ctx context.Context, userID string, p *Profile) error {
	return s.txInsert(ctx, func(tx *gorm.DB) error {
		var id Identity
		err := tx.Take(&id, "realm = ? AND upstream = ? AND upstream_sub = ?", s.realm, p.Upstream, p.Subject).Error
		if err == nil {
			if id.UserID == userID {
				return nil
			}
			return ErrConflict
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if ok, err := exists(tx.Model(&User{}).Where("id = ? AND realm = ?", userID, s.realm)); err != nil || !ok {
			if err == nil {
				err = ErrNotFound
			}
			return err
		}
		t := now()
		return tx.Omit(clause.Associations).Create(&Identity{ID: NewID(), Realm: s.realm, UserID: userID, Upstream: p.Upstream, UpstreamSub: p.Subject, Email: p.Email, Claims: p.Claims, CreatedAt: t, LastLoginAt: t}).Error
	})
}

func (s *Store) Identities(ctx context.Context, userID string) ([]*Identity, error) {
	out := []*Identity{}
	return out, s.q(ctx).Where("user_id = ?", userID).Order("created_at").Find(&out).Error
}

func (s *Store) UnlinkIdentity(ctx context.Context, userID, idID string) (bool, error) {
	found := false
	err := s.tx(ctx, func(tx *gorm.DB) error {
		found = false
		var id Identity
		err := tx.Take(&id, "id = ? AND user_id = ?", idID, userID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		if err := tx.Where("id = ?", idID).Delete(&Identity{}).Error; err != nil {
			return err
		}
		// If the account was created with this sign-in, free the provider account: signing
		// in with it again makes a new account instead of failing on the old record.
		return tx.Model(&User{}).Where("id = ? AND upstream = ? AND upstream_sub = ?", userID, id.Upstream, id.UpstreamSub).
			Updates(map[string]any{"upstream": "unlinked", "upstream_sub": gorm.Expr("id"), "profile_locked": true}).Error
	})
	return found, err
}

// IdentityKeys returns "<upstream>:<sub>" for each provider sign-in the user has now (what
// access and role `subjects` rules match, besides the Gatehouse user ID).
func (s *Store) IdentityKeys(ctx context.Context, userID string) ([]string, error) {
	var ids []Identity
	if err := s.q(ctx).Select("upstream", "upstream_sub").Where("user_id = ?", userID).Find(&ids).Error; err != nil {
		return nil, err
	}
	var out []string
	for _, x := range ids {
		out = append(out, x.Upstream+":"+x.UpstreamSub)
	}
	return out, nil
}

// ---- local users and passwords ------------------------------------------------------------

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

func exists(q *gorm.DB) (bool, error) {
	var n int64
	err := q.Limit(1).Count(&n).Error
	return n > 0, err
}

// emailTaken reports whether another account already owns this address: one that signs in
// with it (has a password) or has it verified.
func emailTaken(tx *gorm.DB, realm, email, exceptUser string) (bool, error) {
	return exists(tx.Model(&User{}).Where(`realm = ? AND email = ? AND id <> ? AND (email_verified = ? OR EXISTS (SELECT 1 FROM passwords p WHERE p.user_id = users.id))`, realm, email, exceptUser, true))
}

// emailVerifiedElsewhere reports whether another account has confirmed this address. Only
// that blocks a provider's address from following the provider: an unconfirmed sign-up
// for the address proves nothing.
func emailVerifiedElsewhere(tx *gorm.DB, realm, email, exceptUser string) (bool, error) {
	return exists(tx.Model(&User{}).Where("realm = ? AND email = ? AND id <> ? AND email_verified = ?", realm, email, exceptUser, true))
}

// passwordElsewhere reports whether another account signs in with a password at this address.
func passwordElsewhere(tx *gorm.DB, realm, email, exceptUser string) (bool, error) {
	return exists(tx.Model(&password{}).Joins("JOIN users u ON u.id = passwords.user_id").Where("u.realm = ? AND u.email = ? AND u.id <> ?", realm, email, exceptUser))
}

// CreateLocalUser creates a password account (the password is set separately, by the
// sign-up itself or by an invite link). ErrConflict if the email is already in use.
func (s *Store) CreateLocalUser(ctx context.Context, email, name string, verified bool) (*User, error) {
	email = normEmail(email)
	id := NewID()
	err := s.tx(ctx, func(tx *gorm.DB) error {
		if taken, err := emailTaken(tx, s.realm, email, ""); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		return tx.Create(&User{ID: id, Realm: s.realm, Upstream: "local", UpstreamSub: id, Email: email, EmailVerified: verified, Name: name, CreatedAt: now(), ProfileLocked: true}).Error
	})
	if err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

// LocalLogin is what a password sign-in needs to know about an account.
type LocalLogin struct {
	User        *User
	Hash        string
	LockedUntil int64
}

// PasswordLogin finds the account that signs in with this email and a password.
func (s *Store) PasswordLogin(ctx context.Context, email string) (*LocalLogin, error) {
	var p password
	err := s.q(ctx).Joins("JOIN users u ON u.id = passwords.user_id").Where("u.realm = ? AND u.email = ?", s.realm, normEmail(email)).
		Order("u.email_verified DESC").Take(&p).Error
	if err != nil {
		return nil, notFound(err)
	}
	u, err := s.User(ctx, p.UserID)
	return &LocalLogin{User: u, Hash: p.Hash, LockedUntil: p.LockedUntil}, err
}

func (s *Store) PasswordHash(ctx context.Context, userID string) (string, error) {
	var p password
	if err := s.q(ctx).Take(&p, "user_id = ?", userID).Error; err != nil {
		return "", notFound(err)
	}
	return p.Hash, nil
}

// SetPassword sets or replaces a user's password hash.
// ErrConflict if another account already signs in with the same email.
func (s *Store) SetPassword(ctx context.Context, userID, hash string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		var u User
		if err := tx.Take(&u, "id = ? AND realm = ?", userID, s.realm).Error; err != nil {
			return notFound(err)
		}
		if u.Email == "" {
			return ErrConflict // a password needs an email to sign in with
		}
		if taken, err := passwordElsewhere(tx, s.realm, u.Email, userID); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		return tx.Omit(clause.Associations).Clauses(upsert([]string{"user_id"}, "hash", "changed_at", "failed_count", "locked_until")).
			Create(&password{UserID: userID, Hash: hash, ChangedAt: now()}).Error
	})
}

func (s *Store) RemovePassword(ctx context.Context, userID string) error {
	return s.q(ctx).Where("user_id = ?", userID).Delete(&password{}).Error
}

func (s *Store) LoginSucceeded(ctx context.Context, userID string) error {
	return s.q(ctx).Model(&User{}).Where("id = ?", userID).Update("last_login_at", now()).Error
}

// ---- profile -------------------------------------------------------------------------------

func (s *Store) UpdateName(ctx context.Context, userID, name string) error {
	return s.q(ctx).Model(&User{}).Where("id = ?", userID).Updates(map[string]any{"name": name, "profile_locked": true}).Error
}

// SetLocale saves a user's chosen language ("" for none: the browser's).
func (s *Store) SetLocale(ctx context.Context, userID, locale string) error {
	return s.q(ctx).Model(&User{}).Where("id = ?", userID).Update("locale", locale).Error
}

// SetEmail changes a user's email. ErrConflict if another account owns it.
func (s *Store) SetEmail(ctx context.Context, userID, email string, verified bool) error {
	email = normEmail(email)
	return s.tx(ctx, func(tx *gorm.DB) error {
		for _, check := range []func(*gorm.DB, string, string, string) (bool, error){emailTaken, passwordElsewhere} {
			if taken, err := check(tx, s.realm, email, userID); err != nil || taken {
				if err == nil {
					err = ErrConflict
				}
				return err
			}
		}
		return tx.Model(&User{}).Where("id = ?", userID).Updates(map[string]any{"email": email, "email_verified": verified, "profile_locked": true}).Error
	})
}

func (s *Store) SetEmailVerified(ctx context.Context, userID string) error {
	return s.q(ctx).Model(&User{}).Where("id = ?", userID).Update("email_verified", true).Error
}

// DeleteUser removes a user and everything that belongs to them (sessions, grants and
// refresh tokens, consents, sign-ins, factors, links, guess counters). The rows are deleted
// here, not left to the schema's cascades, so nothing stays even in a database without them.
//
// It holds the account's lock (txAccount), so guesses at the account wait for it instead of
// making the delete fail; guesses after it fail on the missing user and are refused.
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	return s.txAccount(ctx, userID, func(tx *gorm.DB) error {
		// Only a user of this realm: an ID from another realm is not found here.
		if ok, err := exists(tx.Model(&User{}).Where("id = ? AND realm = ?", userID, s.realm)); err != nil || !ok {
			if err == nil {
				err = ErrNotFound
			}
			return err
		}
		// The clients hear that the user's sessions and grants ended.
		if err := s.logoutUser(tx, userID, ""); err != nil {
			return err
		}
		if err := deleteUserRows(tx, userID); err != nil {
			return err
		}
		res := tx.Where("id = ?", userID).Delete(&User{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// deleteUserRows deletes every row that belongs to userID, except the users row itself.
func deleteUserRows(tx *gorm.DB, userID string) error {
	if err := tx.Where("grant_id IN (?)", tx.Model(&Grant{}).Select("id").Where("user_id = ?", userID)).Delete(&refreshToken{}).Error; err != nil {
		return err
	}
	for _, t := range append([]string{"auth_codes", "challenges", "device_codes", "ciba_requests", "rp_sessions", "login_codes"}, userTables...) {
		if err := tx.Exec(`DELETE FROM `+t+` WHERE user_id = ?`, userID).Error; err != nil {
			return err
		}
	}
	// Sign-ins in progress for the user, or waiting for their second step.
	return tx.Where("user_id = ? OR pending_user_id = ?", userID, userID).Delete(&Interaction{}).Error
}

// deleteOrphans deletes rows whose user (or, for refresh tokens, whose grant) no longer
// exists: what a delete leaves behind in a database without cascading references.
func deleteOrphans(tx *gorm.DB) error {
	for _, t := range append([]string{"auth_codes"}, userTables...) {
		if err := tx.Exec(`DELETE FROM ` + t + ` WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = ` + t + `.user_id)`).Error; err != nil {
			return err
		}
	}
	return tx.Exec(`DELETE FROM refresh_tokens WHERE NOT EXISTS (SELECT 1 FROM grants g WHERE g.id = refresh_tokens.grant_id)`).Error
}

// ---- TOTP and recovery codes ---------------------------------------------------------------

func (s *Store) TOTPSecret(ctx context.Context, userID string) ([]byte, error) {
	var x totp
	if err := s.q(ctx).Take(&x, "user_id = ?", userID).Error; err != nil {
		return nil, notFound(err)
	}
	return x.Secret, nil
}

func (s *Store) SetTOTP(ctx context.Context, userID string, encSecret []byte, step int64) error {
	return s.q(ctx).Omit(clause.Associations).Clauses(upsert([]string{"user_id"}, "secret", "created_at", "last_step")).
		Create(&totp{UserID: userID, Secret: encSecret, CreatedAt: now(), LastStep: step}).Error
}

// UseTOTPStep records that the code for step was used; false if it (or a later one) already was.
func (s *Store) UseTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	res := s.q(ctx).Model(&totp{}).Where("user_id = ? AND last_step < ?", userID, step).Update("last_step", step)
	return res.RowsAffected > 0, res.Error
}

func (s *Store) DeleteTOTP(ctx context.Context, userID string) error {
	return s.q(ctx).Where("user_id = ?", userID).Delete(&totp{}).Error
}

// ReplaceRecoveryCodes stores new recovery code hashes, dropping the old ones.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userID).Delete(&recoveryCode{}).Error; err != nil {
			return err
		}
		t := now()
		for _, h := range hashes {
			if err := tx.Omit(clause.Associations).Create(&recoveryCode{UserID: userID, CodeHash: h, CreatedAt: t}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) UseRecoveryCode(ctx context.Context, userID, hash string) (bool, error) {
	res := s.q(ctx).Model(&recoveryCode{}).Where("user_id = ? AND code_hash = ? AND used_at IS NULL", userID, hash).Update("used_at", now())
	return res.RowsAffected > 0, res.Error
}

func (s *Store) RecoveryCodesLeft(ctx context.Context, userID string) (int, error) {
	var n int64
	err := s.q(ctx).Model(&recoveryCode{}).Where("user_id = ? AND used_at IS NULL", userID).Count(&n).Error
	return int(n), err
}

func (s *Store) DeleteRecoveryCodes(ctx context.Context, userID string) error {
	return s.q(ctx).Where("user_id = ?", userID).Delete(&recoveryCode{}).Error
}

// ---- passkeys ------------------------------------------------------------------------------

type Passkey struct {
	ID         string `json:"id"`
	UserID     string `json:"-"`
	Name       string `json:"name"`
	Credential []byte `json:"-"` // the go-webauthn Credential, as JSON
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

func (s *Store) AddPasskey(ctx context.Context, p *Passkey) error {
	err := s.q(ctx).Omit(clause.Associations).Create(&passkeyRow{ID: p.ID, UserID: p.UserID, Name: p.Name, Credential: string(p.Credential), CreatedAt: now()}).Error
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

func (s *Store) Passkeys(ctx context.Context, userID string) ([]*Passkey, error) {
	var rows []passkeyRow
	if err := s.q(ctx).Where("user_id = ?", userID).Order("created_at").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*Passkey, 0, len(rows))
	for _, r := range rows {
		out = append(out, &Passkey{ID: r.ID, UserID: r.UserID, Name: r.Name, Credential: []byte(r.Credential), CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt})
	}
	return out, nil
}

func (s *Store) UpdatePasskeyCredential(ctx context.Context, id string, cred []byte) error {
	return s.q(ctx).Model(&passkeyRow{}).Where("id = ?", id).Updates(map[string]any{"credential": string(cred), "last_used_at": now()}).Error
}

func (s *Store) DeletePasskey(ctx context.Context, userID, id string) (bool, error) {
	res := s.q(ctx).Where("id = ? AND user_id = ?", id, userID).Delete(&passkeyRow{})
	return res.RowsAffected > 0, res.Error
}

// DeleteFactors removes a user's TOTP, recovery codes, passkeys and phone number (an admin
// MFA reset).
func (s *Store) DeleteFactors(ctx context.Context, userID string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		if ok, err := exists(tx.Model(&User{}).Where("id = ? AND realm = ?", userID, s.realm)); err != nil || !ok {
			if err == nil {
				err = ErrNotFound
			}
			return err
		}
		for _, m := range []any{&totp{}, &recoveryCode{}, &passkeyRow{}} {
			if err := tx.Where("user_id = ?", userID).Delete(m).Error; err != nil {
				return err
			}
		}
		return tx.Model(&User{}).Where("id = ?", userID).Updates(map[string]any{"phone": "", "phone_verified": false}).Error
	})
}

// SetPhone saves a user's phone number ("" removes it).
func (s *Store) SetPhone(ctx context.Context, userID, phone string, verified bool) error {
	return s.q(ctx).Model(&User{}).Where("id = ? AND realm = ?", userID, s.realm).
		Updates(map[string]any{"phone": phone, "phone_verified": verified && phone != ""}).Error
}

// ---- email links ---------------------------------------------------------------------------

type EmailToken struct {
	UserID string
	Kind   string // verify, reset, invite, email_change
	Email  string
}

// CreateEmailToken returns a one-time token; earlier unused tokens of the same kind for the
// user stop working.
//
// It runs under the account's lock (txAccount), not SERIALIZABLE: the UPDATE's scan and the
// INSERT touch the same pages of email_tokens_user for every user, so under SERIALIZABLE
// links asked for by different users at the same moment cancel each other as serialization
// conflicts, often enough to run out of retries under load. The lock makes two requests for
// one account take turns, so the second still spends the first's token.
func (s *Store) CreateEmailToken(ctx context.Context, userID, kind, email string, ttl time.Duration) (string, error) {
	token := NewSecret()
	t := now()
	err := s.txAccount(ctx, userID, func(tx *gorm.DB) error {
		if err := tx.Model(&emailToken{}).Where("user_id = ? AND kind = ? AND used_at IS NULL", userID, kind).Update("used_at", t).Error; err != nil {
			return err
		}
		return tx.Omit(clause.Associations).Create(&emailToken{TokenHash: Hash(token), Realm: s.realm, UserID: userID, Kind: kind, Email: email, CreatedAt: t, ExpiresAt: t + int64(ttl.Seconds())}).Error
	})
	return token, err
}

// UseEmailToken redeems a token of one of the given kinds, once.
func (s *Store) UseEmailToken(ctx context.Context, token string, kinds ...string) (*EmailToken, error) {
	return s.UseEmailTokenHash(ctx, Hash(token), kinds...)
}

// UseEmailTokenHash is UseEmailToken for a token known only by its stored hash (one held
// across a sign-in, see AuthParams.ConfirmEmail).
func (s *Store) UseEmailTokenHash(ctx context.Context, tokenHash string, kinds ...string) (*EmailToken, error) {
	var e EmailToken
	err := s.tx(ctx, func(tx *gorm.DB) error {
		var row emailToken
		if err := tx.Take(&row, "token_hash = ? AND realm = ? AND used_at IS NULL AND expires_at > ?", tokenHash, s.realm, now()).Error; err != nil {
			return notFound(err)
		}
		ok := false
		for _, k := range kinds {
			ok = ok || k == row.Kind
		}
		if !ok {
			return ErrNotFound
		}
		// Spend it only if it is still unspent, so two redemptions can't both succeed.
		res := tx.Model(&emailToken{}).Where("token_hash = ? AND used_at IS NULL", tokenHash).Update("used_at", now())
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		e = EmailToken{UserID: row.UserID, Kind: row.Kind, Email: row.Email}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// PeekEmailToken returns a token's kind without using it (so the page can say what it's for).
func (s *Store) PeekEmailToken(ctx context.Context, token string) (*EmailToken, error) {
	return s.PeekEmailTokenHash(ctx, Hash(token))
}

// PeekEmailTokenHash is PeekEmailToken by the token's stored hash.
func (s *Store) PeekEmailTokenHash(ctx context.Context, tokenHash string) (*EmailToken, error) {
	var row emailToken
	if err := s.q(ctx).Take(&row, "token_hash = ? AND realm = ? AND used_at IS NULL AND expires_at > ?", tokenHash, s.realm, now()).Error; err != nil {
		return nil, notFound(err)
	}
	return &EmailToken{UserID: row.UserID, Kind: row.Kind, Email: row.Email}, nil
}

// ---- ceremony state ------------------------------------------------------------------------

func (s *Store) PutChallenge(ctx context.Context, key, userID, kind string, data []byte, ttl time.Duration) error {
	if data == nil {
		data = []byte{}
	}
	return s.q(ctx).Clauses(upsert([]string{"key"}, "realm", "user_id", "kind", "data", "expires_at")).
		Create(&challenge{Key: Hash(key), Realm: s.realm, UserID: userID, Kind: kind, Data: data, ExpiresAt: now() + int64(ttl.Seconds())}).Error
}

// TakeChallenge returns and deletes a challenge, so each can be answered once.
func (s *Store) TakeChallenge(ctx context.Context, key, kind string) (userID string, data []byte, err error) {
	err = s.tx(ctx, func(tx *gorm.DB) error {
		var c challenge
		if err := tx.Take(&c, "key = ? AND realm = ? AND kind = ? AND expires_at > ?", Hash(key), s.realm, kind, now()).Error; err != nil {
			return notFound(err)
		}
		res := tx.Where("key = ?", Hash(key)).Delete(&challenge{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		userID, data = c.UserID, c.Data
		return nil
	})
	return
}

// PeekChallenge returns a challenge's user and data, without using it up.
func (s *Store) PeekChallenge(ctx context.Context, key, kind string) (userID string, data []byte, err error) {
	var c challenge
	if err := s.q(ctx).Take(&c, "key = ? AND realm = ? AND kind = ? AND expires_at > ?", Hash(key), s.realm, kind, now()).Error; err != nil {
		return "", nil, notFound(err)
	}
	return c.UserID, c.Data, nil
}
