package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Directory integration: the jobs one instance runs at a time (the LDAP sync), the users a
// sync disabled, and the users and groups an identity provider provisions over SCIM.

// ---- jobs claimed by one instance ---------------------------------------------------------

// directoryJob is a periodic job of a realm. Claim is a compare-and-set on ClaimedUntil, so
// of several instances one runs it; one that dies mid-run loses the claim when the lease
// runs out.
type directoryJob struct {
	Realm        string `gorm:"column:realm;primaryKey"`
	Name         string `gorm:"column:name;primaryKey"`
	ClaimedUntil int64  `gorm:"column:claimed_until;not null;default:0"`
	Claim        string `gorm:"column:claim;not null;default:''"`
	LastRunAt    int64  `gorm:"column:last_run_at;not null;default:0"`
	LastResult   string `gorm:"column:last_result;not null;default:''"`
	LastError    string `gorm:"column:last_error;not null;default:''"`
	// LastOutput is what the last run reported (JSON, the job's own shape), or "".
	LastOutput string `gorm:"column:last_output;not null;default:''"`
}

func (directoryJob) TableName() string { return "directory_jobs" }

// JobRun is a claimed run of a job.
type JobRun struct {
	Name  string
	Claim string
}

// JobStatus is what the last run of a job did.
type JobStatus struct {
	Name       string `json:"name"`
	LastRunAt  int64  `json:"last_run_at,omitempty"`
	LastResult string `json:"last_result,omitempty"` // ok | failed
	LastError  string `json:"last_error,omitempty"`
	Running    bool   `json:"running"`
	// LastOutput is what the last run reported (JSON, in the job's own shape), or empty.
	LastOutput json.RawMessage `json:"-"`
}

// ClaimJob claims the job if its last run is at least every ago (or force) and nobody holds
// it; nil if not.
func (s *Store) ClaimJob(ctx context.Context, name string, every, lease time.Duration, force bool) (*JobRun, error) {
	t := now()
	db := s.q(ctx)
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&directoryJob{Realm: s.realm, Name: name}).Error; err != nil {
		return nil, err
	}
	claim := NewSecret()
	q := db.Model(&directoryJob{}).Where("realm = ? AND name = ? AND claimed_until <= ?", s.realm, name, t)
	if !force {
		q = q.Where("last_run_at <= ?", t-int64(every.Seconds()))
	}
	res := q.Updates(map[string]any{"claimed_until": t + int64(lease.Seconds()), "claim": claim})
	if res.Error != nil || res.RowsAffected == 0 {
		return nil, res.Error
	}
	return &JobRun{Name: name, Claim: claim}, nil
}

// FinishJob records a run's outcome, if the claim is still the caller's: its error, and
// what it reported (JSON, or nil).
func (s *Store) FinishJob(ctx context.Context, run *JobRun, runErr error, output []byte) error {
	set := map[string]any{"claimed_until": 0, "claim": "", "last_run_at": now(), "last_result": "ok", "last_error": "", "last_output": string(output)}
	if runErr != nil {
		msg := runErr.Error()
		if len(msg) > 500 {
			msg = msg[:500]
		}
		set["last_result"], set["last_error"] = "failed", msg
	}
	return s.q(ctx).Model(&directoryJob{}).Where("realm = ? AND name = ? AND claim = ?", s.realm, run.Name, run.Claim).Updates(set).Error
}

// Job is the status of a job (zero if it never ran).
func (s *Store) Job(ctx context.Context, name string) (*JobStatus, error) {
	var j directoryJob
	err := s.q(ctx).Take(&j, "realm = ? AND name = ?", s.realm, name).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &JobStatus{Name: name}, nil
	}
	if err != nil {
		return nil, err
	}
	st := &JobStatus{Name: name, LastRunAt: j.LastRunAt, LastResult: j.LastResult, LastError: j.LastError, Running: j.ClaimedUntil > now()}
	if j.LastOutput != "" {
		st.LastOutput = json.RawMessage(j.LastOutput)
	}
	return st, nil
}

// ---- directory accounts ------------------------------------------------------------------

// directoryDisabled records a user the directory sync disabled, so it enables them again
// when their entry is back (and leaves alone users an admin disabled).
type directoryDisabled struct {
	UserID     string `gorm:"column:user_id;primaryKey"`
	Provider   string `gorm:"column:provider;not null"`
	DisabledAt int64  `gorm:"column:disabled_at;not null"`
	OwnedByUser
}

func (directoryDisabled) TableName() string { return "directory_disabled" }

// IdentityUser returns the user an upstream (or directory) account signs in to.
func (s *Store) IdentityUser(ctx context.Context, upstream, sub string) (*User, error) {
	var id Identity
	if err := s.q(ctx).Take(&id, "realm = ? AND upstream = ? AND upstream_sub = ?", s.realm, upstream, sub).Error; err != nil {
		return nil, notFound(err)
	}
	return s.User(ctx, id.UserID)
}

// UpstreamIdentities lists every sign-in of the realm at one upstream (or directory).
func (s *Store) UpstreamIdentities(ctx context.Context, upstream string) ([]*Identity, error) {
	var out []*Identity
	return out, s.q(ctx).Where("realm = ? AND upstream = ?", s.realm, upstream).Order("id").Find(&out).Error
}

// HasIdentityAt reports whether the user signs in at any of these upstreams (or directories).
func (s *Store) HasIdentityAt(ctx context.Context, userID string, upstreams []string) (bool, error) {
	if len(upstreams) == 0 {
		return false, nil
	}
	return exists(s.q(ctx).Model(&Identity{}).Where("user_id = ? AND upstream IN ?", userID, upstreams))
}

// SetDirectoryDisabled disables (or enables) a user for the directory sync. Disabling a user
// that is already disabled (by an admin) changes nothing and records nothing, and enabling
// only enables a user the sync disabled. It reports whether it changed the user.
func (s *Store) SetDirectoryDisabled(ctx context.Context, userID, provider string, disabled bool) (bool, error) {
	u, err := s.User(ctx, userID)
	if err != nil {
		return false, err
	}
	if disabled {
		if u.Disabled {
			return false, nil
		}
		if err := s.SetUserDisabled(ctx, userID, true); err != nil {
			return false, err
		}
		return true, s.q(ctx).Omit(clause.Associations).Clauses(clause.OnConflict{DoNothing: true}).
			Create(&directoryDisabled{UserID: userID, Provider: provider, DisabledAt: now()}).Error
	}
	res := s.q(ctx).Where("user_id = ? AND provider = ?", userID, provider).Delete(&directoryDisabled{})
	if res.Error != nil || res.RowsAffected == 0 {
		return false, res.Error
	}
	if !u.Disabled {
		return false, nil
	}
	return true, s.SetUserDisabled(ctx, userID, false)
}

// SyncGroups makes the user's membership of the managed groups (a directory's mapped
// groups) exactly want, creating missing groups at the top level. It returns the groups
// joined and left.
func (s *Store) SyncGroups(ctx context.Context, userID string, managed, want []string) (added, removed []string, err error) {
	err = s.tx(ctx, func(tx *gorm.DB) error {
		added, removed = nil, nil
		if err := s.userInRealm(tx, userID); err != nil {
			return err
		}
		for _, name := range managed {
			var g Group
			err := tx.Take(&g, "realm = ? AND name = ?", s.realm, name).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				if !slices.Contains(want, name) {
					continue
				}
				g = Group{ID: NewID(), Realm: s.realm, Name: name, Description: "", CreatedAt: now()}
				if err := tx.Create(&g).Error; err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
			in, err := exists(tx.Model(&groupMember{}).Where("group_id = ? AND user_id = ?", g.ID, userID))
			if err != nil {
				return err
			}
			switch should := slices.Contains(want, name); {
			case should && !in:
				if err := tx.Omit(clause.Associations).Create(&groupMember{GroupID: g.ID, UserID: userID, CreatedAt: now()}).Error; err != nil {
					return err
				}
				added = append(added, name)
			case !should && in:
				if err := tx.Where("group_id = ? AND user_id = ?", g.ID, userID).Delete(&groupMember{}).Error; err != nil {
					return err
				}
				removed = append(removed, name)
			}
		}
		return nil
	})
	return added, removed, err
}

// ---- SCIM ----------------------------------------------------------------------------------

// SCIMUser is what SCIM knows of a user it provisioned, beside the user itself.
type SCIMUser struct {
	UserID string `gorm:"column:user_id;primaryKey"`
	Realm  string `gorm:"column:realm;not null;uniqueIndex:scim_users_name,priority:1;index:scim_users_external,priority:1"`
	// UserName as the provider sent it; UserNameKey is its lowercase (userName is
	// case-insensitive and unique, RFC 7643 §4.1.1).
	UserName    string `gorm:"column:user_name;not null"`
	UserNameKey string `gorm:"column:user_name_key;not null;uniqueIndex:scim_users_name,priority:2"`
	ExternalID  string `gorm:"column:external_id;not null;default:'';index:scim_users_external,priority:2"`
	GivenName   string `gorm:"column:given_name;not null;default:''"`
	FamilyName  string `gorm:"column:family_name;not null;default:''"`
	// ClientID is the SCIM client that created the user.
	ClientID  string `gorm:"column:client_id;not null;default:''"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	UpdatedAt int64  `gorm:"column:updated_at;not null;autoUpdateTime:false"`
	OwnedByUser
}

func (SCIMUser) TableName() string { return "scim_users" }

// SCIMGroup is what SCIM knows of a group it provisioned.
type SCIMGroup struct {
	GroupID        string `gorm:"column:group_id;primaryKey"`
	Realm          string `gorm:"column:realm;not null;uniqueIndex:scim_groups_name,priority:1"`
	DisplayName    string `gorm:"column:display_name;not null"`
	DisplayNameKey string `gorm:"column:display_name_key;not null;uniqueIndex:scim_groups_name,priority:2"`
	ExternalID     string `gorm:"column:external_id;not null;default:''"`
	ClientID       string `gorm:"column:client_id;not null;default:''"`
	CreatedAt      int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	UpdatedAt      int64  `gorm:"column:updated_at;not null;autoUpdateTime:false"`
	Group          *Group `gorm:"foreignKey:GroupID;references:ID;constraint:OnDelete:CASCADE" json:"-"`
}

func (SCIMGroup) TableName() string { return "scim_groups" }

// ProvisionedUser is a user with its SCIM record.
type ProvisionedUser struct {
	User *User
	SCIM *SCIMUser
}

// NewProvisionedUser is a user to provision.
type NewProvisionedUser struct {
	UserName, ExternalID, GivenName, FamilyName, ClientID string
	Email, Name                                           string
	EmailVerified, Disabled                               bool
	// Upstream, if set, links the user to Subject at that upstream.
	Upstream, Subject string
}

// SCIM errors.
var (
	// ErrUserNameTaken: another provisioned user has the userName.
	ErrUserNameTaken = errors.New("userName is taken")
	// ErrEmailTaken: an account the provider didn't provision has the email.
	ErrEmailTaken = errors.New("email is taken")
	// ErrSubjectTaken: another account signs in with the externalId at the linked upstream.
	ErrSubjectTaken = errors.New("externalId is taken")
)

func userNameKey(n string) string { return strings.ToLower(strings.TrimSpace(n)) }

// CreateProvisionedUser creates a user for SCIM. It never adopts an existing account.
func (s *Store) CreateProvisionedUser(ctx context.Context, n *NewProvisionedUser) (*ProvisionedUser, error) {
	id := NewID()
	email := normEmail(n.Email)
	err := s.txInsert(ctx, func(tx *gorm.DB) error {
		if taken, err := exists(tx.Model(&SCIMUser{}).Where("realm = ? AND user_name_key = ?", s.realm, userNameKey(n.UserName))); err != nil || taken {
			if err == nil {
				err = ErrUserNameTaken
			}
			return err
		}
		if email != "" {
			if taken, err := emailTaken(tx, s.realm, email, ""); err != nil || taken {
				if err == nil {
					err = ErrEmailTaken
				}
				return err
			}
		}
		if n.Upstream != "" {
			if taken, err := exists(tx.Model(&Identity{}).Where("realm = ? AND upstream = ? AND upstream_sub = ?", s.realm, n.Upstream, n.Subject)); err != nil || taken {
				if err == nil {
					err = ErrSubjectTaken
				}
				return err
			}
		}
		t := now()
		u := &User{ID: id, Realm: s.realm, Upstream: "scim", UpstreamSub: id, Email: email, EmailVerified: n.EmailVerified && email != "",
			Name: n.Name, CreatedAt: t, Disabled: n.Disabled, ProfileLocked: true}
		if err := tx.Create(u).Error; err != nil {
			return err
		}
		if n.Upstream != "" {
			if err := tx.Omit(clause.Associations).Create(&Identity{ID: NewID(), Realm: s.realm, UserID: id, Upstream: n.Upstream, UpstreamSub: n.Subject, Email: email, CreatedAt: t}).Error; err != nil {
				return err
			}
		}
		return tx.Omit(clause.Associations).Create(&SCIMUser{UserID: id, Realm: s.realm, UserName: n.UserName, UserNameKey: userNameKey(n.UserName),
			ExternalID: n.ExternalID, GivenName: n.GivenName, FamilyName: n.FamilyName, ClientID: n.ClientID, CreatedAt: t, UpdatedAt: t}).Error
	})
	if isUnique(err) {
		err = ErrUserNameTaken
	}
	if err != nil {
		return nil, err
	}
	return s.ProvisionedUser(ctx, id)
}

// ProvisionedUser returns a user SCIM provisioned. ErrNotFound for any other user.
func (s *Store) ProvisionedUser(ctx context.Context, id string) (*ProvisionedUser, error) {
	var su SCIMUser
	if err := s.q(ctx).Take(&su, "user_id = ? AND realm = ?", id, s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	u, err := s.User(ctx, id)
	if err != nil {
		return nil, err
	}
	return &ProvisionedUser{User: u, SCIM: &su}, nil
}

// IsProvisioned reports whether SCIM provisioned the user (and hasn't deleted it).
func (s *Store) IsProvisioned(ctx context.Context, id string) (bool, error) {
	return exists(s.q(ctx).Model(&SCIMUser{}).Where("user_id = ? AND realm = ?", id, s.realm))
}

// ProvisionedUsers lists every user SCIM provisioned in the realm, oldest first.
func (s *Store) ProvisionedUsers(ctx context.Context) ([]*ProvisionedUser, error) {
	var rows []*SCIMUser
	if err := s.q(ctx).Where("realm = ?", s.realm).Order("created_at, user_id").Find(&rows).Error; err != nil {
		return nil, err
	}
	var users []*User
	if err := s.q(ctx).Where("realm = ? AND id IN (?)", s.realm, s.q(ctx).Model(&SCIMUser{}).Select("user_id").Where("realm = ?", s.realm)).Find(&users).Error; err != nil {
		return nil, err
	}
	byID := make(map[string]*User, len(users))
	for _, u := range users {
		byID[u.ID] = u
	}
	out := make([]*ProvisionedUser, 0, len(rows))
	for _, r := range rows {
		if u := byID[r.UserID]; u != nil {
			out = append(out, &ProvisionedUser{User: u, SCIM: r})
		}
	}
	return out, nil
}

// ProvisionedChange is a full replacement of what SCIM sets on a user.
type ProvisionedChange struct {
	UserName, ExternalID, GivenName, FamilyName string
	Email, Name                                 string
	EmailVerified                               bool
}

// UpdateProvisionedUser replaces a provisioned user's SCIM fields and profile. (Disabling is
// SetUserDisabled.)
func (s *Store) UpdateProvisionedUser(ctx context.Context, id string, c *ProvisionedChange) error {
	email := normEmail(c.Email)
	err := s.tx(ctx, func(tx *gorm.DB) error {
		var su SCIMUser
		if err := tx.Take(&su, "user_id = ? AND realm = ?", id, s.realm).Error; err != nil {
			return notFound(err)
		}
		key := userNameKey(c.UserName)
		if key != su.UserNameKey {
			if taken, err := exists(tx.Model(&SCIMUser{}).Where("realm = ? AND user_name_key = ? AND user_id <> ?", s.realm, key, id)); err != nil || taken {
				if err == nil {
					err = ErrUserNameTaken
				}
				return err
			}
		}
		if email != "" {
			for _, check := range []func(*gorm.DB, string, string, string) (bool, error){emailTaken, passwordElsewhere} {
				if taken, err := check(tx, s.realm, email, id); err != nil || taken {
					if err == nil {
						err = ErrEmailTaken
					}
					return err
				}
			}
		}
		if err := tx.Model(&SCIMUser{}).Where("user_id = ?", id).Updates(map[string]any{"user_name": c.UserName, "user_name_key": key,
			"external_id": c.ExternalID, "given_name": c.GivenName, "family_name": c.FamilyName, "updated_at": now()}).Error; err != nil {
			return err
		}
		var u User
		if err := tx.Take(&u, "id = ?", id).Error; err != nil {
			return notFound(err)
		}
		verified := c.EmailVerified && email != ""
		if email == u.Email && !c.EmailVerified {
			verified = u.EmailVerified // the provider doesn't vouch, but a confirmation stands
		}
		return tx.Model(&User{}).Where("id = ?", id).Updates(map[string]any{"email": email, "email_verified": verified, "name": c.Name}).Error
	})
	if isUnique(err) {
		err = ErrUserNameTaken
	}
	return err
}

// DeleteGroupRows removes a group's SCIM record (before the group is deleted).
func deleteSCIMGroup(tx *gorm.DB, groupID string) error {
	return tx.Where("group_id = ?", groupID).Delete(&SCIMGroup{}).Error
}

// ProvisionedGroup is a group with its SCIM record and direct members.
type ProvisionedGroup struct {
	Group   *Group
	SCIM    *SCIMGroup
	Members []string // user IDs
}

// CreateProvisionedGroup creates a group for SCIM, named name (a group name) and shown as
// displayName. ErrConflict if either is taken.
func (s *Store) CreateProvisionedGroup(ctx context.Context, name, displayName, externalID, clientID string, members []string) (*ProvisionedGroup, error) {
	id := NewID()
	err := s.txInsert(ctx, func(tx *gorm.DB) error {
		if taken, err := exists(tx.Model(&SCIMGroup{}).Where("realm = ? AND display_name_key = ?", s.realm, userNameKey(displayName))); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		if taken, err := exists(tx.Model(&Group{}).Where("realm = ? AND name = ?", s.realm, name)); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		t := now()
		if err := tx.Create(&Group{ID: id, Realm: s.realm, Name: name, Description: displayName, CreatedAt: t}).Error; err != nil {
			return err
		}
		if err := tx.Omit(clause.Associations).Create(&SCIMGroup{GroupID: id, Realm: s.realm, DisplayName: displayName, DisplayNameKey: userNameKey(displayName),
			ExternalID: externalID, ClientID: clientID, CreatedAt: t, UpdatedAt: t}).Error; err != nil {
			return err
		}
		return s.setMembers(tx, id, members)
	})
	if isUnique(err) {
		err = ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return s.ProvisionedGroup(ctx, id)
}

// setMembers makes a group's direct members exactly the provisioned users listed.
// ErrNotFound if one isn't a provisioned user of the realm.
func (s *Store) setMembers(tx *gorm.DB, groupID string, members []string) error {
	slices.Sort(members)
	members = slices.Compact(members)
	if len(members) > 0 {
		var n int64
		if err := tx.Model(&SCIMUser{}).Where("realm = ? AND user_id IN ?", s.realm, members).Count(&n).Error; err != nil {
			return err
		}
		if n != int64(len(members)) {
			return ErrNotFound
		}
	}
	var have []string
	if err := tx.Model(&groupMember{}).Where("group_id = ?", groupID).Pluck("user_id", &have).Error; err != nil {
		return err
	}
	for _, u := range have {
		if !slices.Contains(members, u) {
			if err := tx.Where("group_id = ? AND user_id = ?", groupID, u).Delete(&groupMember{}).Error; err != nil {
				return err
			}
		}
	}
	for _, u := range members {
		if !slices.Contains(have, u) {
			if err := tx.Omit(clause.Associations).Create(&groupMember{GroupID: groupID, UserID: u, CreatedAt: now()}).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

// ProvisionedGroup returns a group SCIM provisioned. ErrNotFound for any other group.
func (s *Store) ProvisionedGroup(ctx context.Context, id string) (*ProvisionedGroup, error) {
	var sg SCIMGroup
	if err := s.q(ctx).Take(&sg, "group_id = ? AND realm = ?", id, s.realm).Error; err != nil {
		return nil, notFound(err)
	}
	var g Group
	if err := s.q(ctx).Take(&g, "id = ?", id).Error; err != nil {
		return nil, notFound(err)
	}
	var members []string
	if err := s.q(ctx).Model(&groupMember{}).Where("group_id = ?", id).Order("user_id").Pluck("user_id", &members).Error; err != nil {
		return nil, err
	}
	return &ProvisionedGroup{Group: &g, SCIM: &sg, Members: members}, nil
}

// ProvisionedGroups lists every group SCIM provisioned in the realm, oldest first.
func (s *Store) ProvisionedGroups(ctx context.Context) ([]*ProvisionedGroup, error) {
	var rows []*SCIMGroup
	if err := s.q(ctx).Where("realm = ?", s.realm).Order("created_at, group_id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*ProvisionedGroup, 0, len(rows))
	for _, r := range rows {
		g, err := s.ProvisionedGroup(ctx, r.GroupID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// GroupChangeSCIM is a change to a provisioned group: the fields that are set.
type GroupChangeSCIM struct {
	DisplayName *string
	ExternalID  *string
	// Members replaces the members; Add and Remove change them.
	Members     *[]string
	Add, Remove []string
}

// UpdateProvisionedGroup changes a provisioned group. ErrNotFound for a member that isn't a
// provisioned user, ErrConflict for a display name another group has.
func (s *Store) UpdateProvisionedGroup(ctx context.Context, id string, c *GroupChangeSCIM) error {
	err := s.tx(ctx, func(tx *gorm.DB) error {
		var sg SCIMGroup
		if err := tx.Take(&sg, "group_id = ? AND realm = ?", id, s.realm).Error; err != nil {
			return notFound(err)
		}
		set := map[string]any{"updated_at": now()}
		if c.DisplayName != nil {
			key := userNameKey(*c.DisplayName)
			if taken, err := exists(tx.Model(&SCIMGroup{}).Where("realm = ? AND display_name_key = ? AND group_id <> ?", s.realm, key, id)); err != nil || taken {
				if err == nil {
					err = ErrConflict
				}
				return err
			}
			set["display_name"], set["display_name_key"] = *c.DisplayName, key
			if err := tx.Model(&Group{}).Where("id = ?", id).Update("description", *c.DisplayName).Error; err != nil {
				return err
			}
		}
		if c.ExternalID != nil {
			set["external_id"] = *c.ExternalID
		}
		if err := tx.Model(&SCIMGroup{}).Where("group_id = ?", id).Updates(set).Error; err != nil {
			return err
		}
		if c.Members == nil && len(c.Add) == 0 && len(c.Remove) == 0 {
			return nil
		}
		var members []string
		if c.Members != nil {
			members = slices.Clone(*c.Members)
		} else if err := tx.Model(&groupMember{}).Where("group_id = ?", id).Pluck("user_id", &members).Error; err != nil {
			return err
		}
		members = append(members, c.Add...)
		members = slices.DeleteFunc(members, func(u string) bool { return slices.Contains(c.Remove, u) })
		return s.setMembers(tx, id, members)
	})
	if isUnique(err) {
		err = ErrConflict
	}
	return err
}

// DeleteProvisionedGroup deletes a provisioned group (with its memberships).
func (s *Store) DeleteProvisionedGroup(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		if ok, err := exists(tx.Model(&SCIMGroup{}).Where("group_id = ? AND realm = ?", id, s.realm)); err != nil || !ok {
			if err == nil {
				err = ErrNotFound
			}
			return err
		}
		if has, err := exists(tx.Model(&Group{}).Where("realm = ? AND parent_id = ?", s.realm, id)); err != nil || has {
			if err == nil {
				err = ErrHasChildren
			}
			return err
		}
		if err := deleteSCIMGroup(tx, id); err != nil {
			return err
		}
		if err := tx.Where("group_id = ?", id).Delete(&groupMember{}).Error; err != nil {
			return err
		}
		return tx.Where("id = ?", id).Delete(&Group{}).Error
	})
}

// ProvisionedGroupIDs lists the provisioned groups a user is a direct member of.
func (s *Store) ProvisionedGroupIDs(ctx context.Context, userID string) ([]*SCIMGroup, error) {
	var out []*SCIMGroup
	return out, s.q(ctx).Where("realm = ? AND group_id IN (?)", s.realm, s.q(ctx).Model(&groupMember{}).Select("group_id").Where("user_id = ?", userID)).
		Order("display_name_key").Find(&out).Error
}

// UnprovisionUser forgets that SCIM provisioned a user (the account stays): its SCIM record
// and its memberships of provisioned groups go.
func (s *Store) UnprovisionUser(ctx context.Context, userID string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		res := tx.Where("user_id = ? AND realm = ?", userID, s.realm).Delete(&SCIMUser{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return tx.Where("user_id = ? AND group_id IN (?)", userID, tx.Model(&SCIMGroup{}).Select("group_id").Where("realm = ?", s.realm)).
			Delete(&groupMember{}).Error
	})
}
