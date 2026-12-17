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

// Organizations (B2B customers within a realm), their members and invitations.

var (
	// ErrDomainTaken: another organization of the realm has the domain.
	ErrDomainTaken = errors.New("the domain belongs to another organization")
	// ErrLastOwner: the change would leave the organization without an owner.
	ErrLastOwner = errors.New("the organization would have no owner")
)

// Organization is a business customer within a realm.
type Organization struct {
	ID    string `gorm:"column:id;primaryKey" json:"id"`
	Realm string `gorm:"column:realm;not null;uniqueIndex:organizations_realm_slug,priority:1" json:"-"`
	Slug  string `gorm:"column:slug;not null;uniqueIndex:organizations_realm_slug,priority:2" json:"slug"`
	Name  string `gorm:"column:name;not null" json:"name"`
	// Domains are email domains that belong to the organization: a user whose verified
	// address is at one is sent to Upstream to sign in, when it is set.
	Domains []string `gorm:"column:domains;not null;serializer:json;type:text" json:"domains"`
	// Upstream is the provider the organization's members sign in through, or "".
	Upstream  string `gorm:"column:upstream;not null;default:''" json:"upstream,omitempty"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
}

func (Organization) TableName() string { return "organizations" }

// OrgMember is a user's membership of an organization: their base role (owner, admin or
// member) and any custom roles.
type OrgMember struct {
	OrgID     string        `gorm:"column:org_id;primaryKey" json:"org_id"`
	UserID    string        `gorm:"column:user_id;primaryKey;index:org_members_user" json:"user_id"`
	Role      string        `gorm:"column:role;not null" json:"role"`
	Roles     []string      `gorm:"column:roles;not null;serializer:json;type:text" json:"roles"`
	CreatedAt int64         `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
	Org       *Organization `gorm:"foreignKey:OrgID;references:ID;constraint:OnDelete:CASCADE" json:"-"`
	OwnedByUser
}

func (OrgMember) TableName() string { return "org_members" }

// AllRoles is the base role and the custom ones.
func (m *OrgMember) AllRoles() []string { return append([]string{m.Role}, m.Roles...) }

// OrgInvite is an invitation into an organization, for an email address: whoever signs in
// with that address, verified, may accept it on their account page.
type OrgInvite struct {
	ID        string        `gorm:"column:id;primaryKey" json:"id"`
	Realm     string        `gorm:"column:realm;not null" json:"-"`
	OrgID     string        `gorm:"column:org_id;not null;index:org_invites_org" json:"org_id"`
	Email     string        `gorm:"column:email;not null;index:org_invites_email" json:"email"`
	Role      string        `gorm:"column:role;not null" json:"role"`
	Roles     []string      `gorm:"column:roles;not null;serializer:json;type:text" json:"roles"`
	InvitedBy string        `gorm:"column:invited_by;not null;default:''" json:"invited_by,omitempty"` // a user ID, or "" for an admin
	CreatedAt int64         `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
	ExpiresAt int64         `gorm:"column:expires_at;not null" json:"expires_at"`
	Org       *Organization `gorm:"foreignKey:OrgID;references:ID;constraint:OnDelete:CASCADE" json:"-"`
}

func (OrgInvite) TableName() string { return "org_invites" }

// jsonText is v as JSON text, for a column the models (de)serialize as JSON.
func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// domainsTaken reports a domain of domains that another organization of the realm has.
func domainsTaken(tx *gorm.DB, realm, exceptOrg string, domains []string) (bool, error) {
	if len(domains) == 0 {
		return false, nil
	}
	var others []*Organization
	if err := tx.Where("realm = ? AND id <> ?", realm, exceptOrg).Find(&others).Error; err != nil {
		return false, err
	}
	for _, o := range others {
		for _, d := range o.Domains {
			if slices.Contains(domains, d) {
				return true, nil
			}
		}
	}
	return false, nil
}

// CreateOrg adds an organization. ErrConflict if the slug is taken, ErrDomainTaken.
func (s *Store) CreateOrg(ctx context.Context, o *Organization) error {
	o.ID, o.Realm, o.CreatedAt = NewID(), s.realm, now()
	if o.Domains == nil {
		o.Domains = []string{}
	}
	err := s.tx(ctx, func(tx *gorm.DB) error {
		if taken, err := exists(tx.Model(&Organization{}).Where("realm = ? AND slug = ?", s.realm, o.Slug)); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		if taken, err := domainsTaken(tx, s.realm, "", o.Domains); err != nil || taken {
			if err == nil {
				err = ErrDomainTaken
			}
			return err
		}
		return tx.Create(o).Error
	})
	if isUnique(err) {
		err = ErrConflict
	}
	return err
}

// Orgs lists the realm's organizations, by slug.
func (s *Store) Orgs(ctx context.Context) ([]*Organization, error) {
	out := []*Organization{}
	return out, s.q(ctx).Where("realm = ?", s.realm).Order("slug").Find(&out).Error
}

// Org returns the realm's organization with this ID or slug.
func (s *Store) Org(ctx context.Context, idOrSlug string) (*Organization, error) {
	var o Organization
	err := s.q(ctx).Take(&o, "realm = ? AND id = ?", s.realm, idOrSlug).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = s.q(ctx).Take(&o, "realm = ? AND slug = ?", s.realm, idOrSlug).Error
	}
	if err != nil {
		return nil, notFound(err)
	}
	return &o, nil
}

// OrgByDomain returns the organization an email domain belongs to.
func (s *Store) OrgByDomain(ctx context.Context, domain string) (*Organization, error) {
	all, err := s.Orgs(ctx)
	if err != nil {
		return nil, err
	}
	domain = strings.ToLower(domain)
	for _, o := range all {
		if slices.Contains(o.Domains, domain) {
			return o, nil
		}
	}
	return nil, ErrNotFound
}

// OrgChange is what UpdateOrg changes: the fields that are set.
type OrgChange struct {
	Name     *string
	Domains  *[]string
	Upstream *string
}

// UpdateOrg changes an organization. ErrDomainTaken.
func (s *Store) UpdateOrg(ctx context.Context, id string, c OrgChange) (*Organization, error) {
	var o Organization
	err := s.tx(ctx, func(tx *gorm.DB) error {
		if err := tx.Take(&o, "realm = ? AND id = ?", s.realm, id).Error; err != nil {
			return notFound(err)
		}
		set := map[string]any{}
		if c.Name != nil {
			o.Name, set["name"] = *c.Name, *c.Name
		}
		if c.Upstream != nil {
			o.Upstream, set["upstream"] = *c.Upstream, *c.Upstream
		}
		if c.Domains != nil {
			if taken, err := domainsTaken(tx, s.realm, o.ID, *c.Domains); err != nil || taken {
				if err == nil {
					err = ErrDomainTaken
				}
				return err
			}
			o.Domains = *c.Domains
			if o.Domains == nil {
				o.Domains = []string{}
			}
			if err := tx.Exec(`UPDATE organizations SET domains = ? WHERE id = ?`, jsonText(o.Domains), o.ID).Error; err != nil {
				return err
			}
		}
		if len(set) == 0 {
			return nil
		}
		return tx.Model(&Organization{}).Where("id = ?", o.ID).Updates(set).Error
	})
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// DeleteOrg removes an organization, its memberships and invitations.
func (s *Store) DeleteOrg(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		if ok, err := exists(tx.Model(&Organization{}).Where("realm = ? AND id = ?", s.realm, id)); err != nil || !ok {
			if err == nil {
				err = ErrNotFound
			}
			return err
		}
		if err := tx.Where("org_id = ?", id).Delete(&OrgMember{}).Error; err != nil {
			return err
		}
		if err := tx.Where("org_id = ?", id).Delete(&OrgInvite{}).Error; err != nil {
			return err
		}
		return tx.Where("id = ?", id).Delete(&Organization{}).Error
	})
}

// OrgMemberUser is a member with their account.
type OrgMemberUser struct {
	OrgMember
	User *User
}

// OrgMembers lists an organization's members.
func (s *Store) OrgMembers(ctx context.Context, orgID string) ([]*OrgMemberUser, error) {
	var ms []*OrgMember
	if err := s.q(ctx).Where("org_id = ?", orgID).Order("created_at, user_id").Find(&ms).Error; err != nil {
		return nil, err
	}
	out := []*OrgMemberUser{}
	for _, m := range ms {
		u, err := s.User(ctx, m.UserID)
		if err != nil {
			continue
		}
		out = append(out, &OrgMemberUser{OrgMember: *m, User: u})
	}
	return out, nil
}

// UserOrg is one of a user's memberships, with its organization.
type UserOrg struct {
	Org    *Organization
	Member *OrgMember
}

// UserOrgs lists the organizations a user is a member of, by slug.
func (s *Store) UserOrgs(ctx context.Context, userID string) ([]*UserOrg, error) {
	var ms []*OrgMember
	if err := s.q(ctx).Where("user_id = ?", userID).Find(&ms).Error; err != nil {
		return nil, err
	}
	out := []*UserOrg{}
	for _, m := range ms {
		var o Organization
		if err := s.q(ctx).Take(&o, "realm = ? AND id = ?", s.realm, m.OrgID).Error; err != nil {
			continue
		}
		out = append(out, &UserOrg{Org: &o, Member: m})
	}
	slices.SortFunc(out, func(a, b *UserOrg) int { return strings.Compare(a.Org.Slug, b.Org.Slug) })
	return out, nil
}

// OrgMembership returns a user's membership of an organization (ErrNotFound if none).
func (s *Store) OrgMembership(ctx context.Context, orgID, userID string) (*OrgMember, error) {
	var m OrgMember
	err := s.q(ctx).Where("org_id = ? AND user_id = ? AND org_id IN (?)", orgID, userID,
		s.q(ctx).Model(&Organization{}).Select("id").Where("realm = ?", s.realm)).Take(&m).Error
	if err != nil {
		return nil, notFound(err)
	}
	return &m, nil
}

// ownersLeft counts an organization's owners.
func ownersLeft(tx *gorm.DB, orgID string) (int64, error) {
	var n int64
	return n, tx.Model(&OrgMember{}).Where("org_id = ? AND role = ?", orgID, "owner").Count(&n).Error
}

// SetOrgMember adds a user to an organization or changes their roles. ErrLastOwner if it
// would demote the last owner.
func (s *Store) SetOrgMember(ctx context.Context, orgID, userID, role string, roles []string) error {
	if roles == nil {
		roles = []string{}
	}
	return s.tx(ctx, func(tx *gorm.DB) error {
		if ok, err := exists(tx.Model(&Organization{}).Where("realm = ? AND id = ?", s.realm, orgID)); err != nil || !ok {
			if err == nil {
				err = ErrNotFound
			}
			return err
		}
		if err := s.userInRealm(tx, userID); err != nil {
			return err
		}
		row := &OrgMember{OrgID: orgID, UserID: userID, Role: role, Roles: roles, CreatedAt: now()}
		if err := tx.Omit(clause.Associations).Clauses(upsert([]string{"org_id", "user_id"}, "role", "roles")).Create(row).Error; err != nil {
			return err
		}
		if role != "owner" {
			if n, err := ownersLeft(tx, orgID); err != nil || n == 0 {
				if err == nil {
					// An organization without members has no owner to keep; one that had
					// an owner must keep one.
					if had, err2 := exists(tx.Model(&OrgMember{}).Where("org_id = ? AND user_id <> ?", orgID, userID)); err2 != nil || had {
						if err2 == nil {
							err = ErrLastOwner
						} else {
							err = err2
						}
					}
				}
				return err
			}
		}
		return nil
	})
}

// RemoveOrgMember takes a user out of an organization; false if they weren't in it.
// ErrLastOwner if they are its last owner and others remain.
func (s *Store) RemoveOrgMember(ctx context.Context, orgID, userID string) (bool, error) {
	removed := false
	err := s.tx(ctx, func(tx *gorm.DB) error {
		removed = false
		var m OrgMember
		err := tx.Where("org_id = ? AND user_id = ? AND org_id IN (?)", orgID, userID,
			tx.Model(&Organization{}).Select("id").Where("realm = ?", s.realm)).Take(&m).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := tx.Where("org_id = ? AND user_id = ?", orgID, userID).Delete(&OrgMember{}).Error; err != nil {
			return err
		}
		if m.Role == "owner" {
			n, err := ownersLeft(tx, orgID)
			if err != nil {
				return err
			}
			if others, err := exists(tx.Model(&OrgMember{}).Where("org_id = ?", orgID)); err != nil || (n == 0 && others) {
				if err == nil {
					err = ErrLastOwner
				}
				return err
			}
		}
		removed = true
		return nil
	})
	return removed, err
}

// CreateOrgInvite stores an invitation. An earlier invitation of the address into the
// same organization is replaced.
func (s *Store) CreateOrgInvite(ctx context.Context, inv *OrgInvite, ttl time.Duration) error {
	t := now()
	inv.ID, inv.Realm, inv.CreatedAt, inv.ExpiresAt = NewID(), s.realm, t, t+int64(ttl.Seconds())
	inv.Email = normEmail(inv.Email)
	if inv.Roles == nil {
		inv.Roles = []string{}
	}
	return s.tx(ctx, func(tx *gorm.DB) error {
		if ok, err := exists(tx.Model(&Organization{}).Where("realm = ? AND id = ?", s.realm, inv.OrgID)); err != nil || !ok {
			if err == nil {
				err = ErrNotFound
			}
			return err
		}
		if err := tx.Where("org_id = ? AND email = ?", inv.OrgID, inv.Email).Delete(&OrgInvite{}).Error; err != nil {
			return err
		}
		return tx.Omit(clause.Associations).Create(inv).Error
	})
}

// OrgInvites lists an organization's pending invitations.
func (s *Store) OrgInvites(ctx context.Context, orgID string) ([]*OrgInvite, error) {
	out := []*OrgInvite{}
	return out, s.q(ctx).Where("realm = ? AND org_id = ? AND expires_at > ?", s.realm, orgID, now()).Order("created_at").Find(&out).Error
}

// InvitesFor lists the pending invitations to an email address.
func (s *Store) InvitesFor(ctx context.Context, email string) ([]*OrgInvite, error) {
	out := []*OrgInvite{}
	if email = normEmail(email); email == "" {
		return out, nil
	}
	return out, s.q(ctx).Where("realm = ? AND email = ? AND expires_at > ?", s.realm, email, now()).Order("created_at").Find(&out).Error
}

// DeleteOrgInvite withdraws an invitation (of the organization, unless orgID is "");
// false if there was none.
func (s *Store) DeleteOrgInvite(ctx context.Context, orgID, id string) (bool, error) {
	q := s.q(ctx).Where("realm = ? AND id = ?", s.realm, id)
	if orgID != "" {
		q = q.Where("org_id = ?", orgID)
	}
	res := q.Delete(&OrgInvite{})
	return res.RowsAffected > 0, res.Error
}

// AcceptOrgInvite makes the user a member with the invitation's roles, if the invitation
// is to email (their verified address) and still valid, and uses it up. A user already in
// the organization keeps their base role and gains the invitation's custom roles. It
// returns the invitation (ErrNotFound if it isn't theirs to accept).
func (s *Store) AcceptOrgInvite(ctx context.Context, id, userID, email string) (*OrgInvite, error) {
	var inv OrgInvite
	err := s.tx(ctx, func(tx *gorm.DB) error {
		if err := tx.Take(&inv, "realm = ? AND id = ? AND email = ? AND expires_at > ?", s.realm, id, normEmail(email), now()).Error; err != nil {
			return notFound(err)
		}
		if err := s.userInRealm(tx, userID); err != nil {
			return err
		}
		var m OrgMember
		err := tx.Take(&m, "org_id = ? AND user_id = ?", inv.OrgID, userID).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			row := &OrgMember{OrgID: inv.OrgID, UserID: userID, Role: inv.Role, Roles: inv.Roles, CreatedAt: now()}
			if err := tx.Omit(clause.Associations).Create(row).Error; err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			roles := slices.Clone(m.Roles)
			for _, r := range inv.Roles {
				if !slices.Contains(roles, r) {
					roles = append(roles, r)
				}
			}
			if err := tx.Exec(`UPDATE org_members SET roles = ? WHERE org_id = ? AND user_id = ?`, jsonText(roles), inv.OrgID, userID).Error; err != nil {
				return err
			}
		}
		return tx.Where("id = ?", inv.ID).Delete(&OrgInvite{}).Error
	})
	if err != nil {
		return nil, err
	}
	return &inv, nil
}
