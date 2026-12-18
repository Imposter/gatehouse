package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Groups, role assignments and custom attributes: the parts of the authorization model
// kept in the database (the rest is configuration).

var (
	// ErrCycle: the change would nest a group under itself.
	ErrCycle = errors.New("groups would nest in a cycle")
	// ErrTooDeep: the change would nest groups deeper than allowed.
	ErrTooDeep = errors.New("groups would nest too deeply")
	// ErrHasChildren: the group has groups nested under it.
	ErrHasChildren = errors.New("the group has groups nested under it")
)

// Group is a group kept in the database. Its name is unique in its realm.
type Group struct {
	ID          string `gorm:"column:id;primaryKey" json:"id"`
	Realm       string `gorm:"column:realm;not null;uniqueIndex:user_groups_realm_name,priority:1" json:"-"`
	Name        string `gorm:"column:name;not null;uniqueIndex:user_groups_realm_name,priority:2" json:"name"`
	Description string `gorm:"column:description;not null;default:''" json:"description"`
	// ParentID is the group this one is nested under, or "".
	ParentID  string `gorm:"column:parent_id;not null;default:'';index:user_groups_parent" json:"parent_id,omitempty"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
}

func (Group) TableName() string { return "user_groups" }

// groupMember is a user's membership of a group (not of the groups above it: that follows).
type groupMember struct {
	GroupID   string `gorm:"column:group_id;primaryKey"`
	UserID    string `gorm:"column:user_id;primaryKey;index:group_members_user"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	Group     *Group `gorm:"foreignKey:GroupID;references:ID;constraint:OnDelete:CASCADE" json:"-"`
	OwnedByUser
}

func (groupMember) TableName() string { return "group_members" }

// Groups lists the realm's groups, by name.
func (s *Store) Groups(ctx context.Context) ([]*Group, error) {
	out := []*Group{}
	return out, s.q(ctx).Where("realm = ?", s.realm).Order("name").Find(&out).Error
}

// GroupByName returns the realm's group with this name.
func (s *Store) GroupByName(ctx context.Context, name string) (*Group, error) {
	var g Group
	if err := s.q(ctx).Take(&g, "realm = ? AND name = ?", s.realm, name).Error; err != nil {
		return nil, notFound(err)
	}
	return &g, nil
}

// groupDepths reads every group of the realm and returns them by ID.
func groupsByID(tx *gorm.DB, realm string) (map[string]*Group, error) {
	var all []*Group
	if err := tx.Where("realm = ?", realm).Find(&all).Error; err != nil {
		return nil, err
	}
	m := make(map[string]*Group, len(all))
	for _, g := range all {
		m[g.ID] = g
	}
	return m, nil
}

// depthOf is how deep a group sits: 1 at the top.
func depthOf(all map[string]*Group, id string) int {
	d := 0
	for seen := map[string]bool{}; id != "" && !seen[id]; d++ {
		seen[id] = true
		g := all[id]
		if g == nil {
			break
		}
		id = g.ParentID
	}
	return d
}

// heightOf is how many levels a group's subtree has: 1 without nested groups.
func heightOf(all map[string]*Group, id string) int {
	h := 1
	for _, g := range all {
		if g.ParentID == id && g.ID != id {
			h = max(h, 1+heightOf(all, g.ID))
		}
	}
	return h
}

// CreateGroup adds a group, nested under parent (a group name) unless parent is "".
// ErrConflict if the name is taken, ErrNotFound if the parent doesn't exist, ErrTooDeep.
func (s *Store) CreateGroup(ctx context.Context, name, description, parent string, maxDepth int) (*Group, error) {
	g := &Group{ID: NewID(), Realm: s.realm, Name: name, Description: description, CreatedAt: now()}
	err := s.tx(ctx, func(tx *gorm.DB) error {
		g.ParentID = ""
		if parent != "" {
			var p Group
			if err := tx.Take(&p, "realm = ? AND name = ?", s.realm, parent).Error; err != nil {
				return notFound(err)
			}
			all, err := groupsByID(tx, s.realm)
			if err != nil {
				return err
			}
			if depthOf(all, p.ID)+1 > maxDepth {
				return ErrTooDeep
			}
			g.ParentID = p.ID
		}
		if taken, err := exists(tx.Model(&Group{}).Where("realm = ? AND name = ?", s.realm, name)); err != nil || taken {
			if err == nil {
				err = ErrConflict
			}
			return err
		}
		return tx.Create(g).Error
	})
	if isUnique(err) {
		err = ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return g, nil
}

// GroupChange is what UpdateGroup changes: the fields that are set.
type GroupChange struct {
	Description *string
	// Parent is the name of the group to nest under; "" moves the group to the top.
	Parent *string
}

// UpdateGroup changes a group. ErrCycle if the new parent is the group or nested under
// it, ErrTooDeep if the move nests groups too deeply, ErrNotFound for a missing group or
// parent.
func (s *Store) UpdateGroup(ctx context.Context, name string, c GroupChange, maxDepth int) (*Group, error) {
	var g Group
	err := s.tx(ctx, func(tx *gorm.DB) error {
		if err := tx.Take(&g, "realm = ? AND name = ?", s.realm, name).Error; err != nil {
			return notFound(err)
		}
		set := map[string]any{}
		if c.Description != nil {
			set["description"] = *c.Description
			g.Description = *c.Description
		}
		if c.Parent != nil {
			parentID := ""
			if *c.Parent != "" {
				var p Group
				if err := tx.Take(&p, "realm = ? AND name = ?", s.realm, *c.Parent).Error; err != nil {
					return notFound(err)
				}
				all, err := groupsByID(tx, s.realm)
				if err != nil {
					return err
				}
				// The new parent must not be the group or anything below it.
				for id, seen := p.ID, map[string]bool{}; id != "" && !seen[id]; id = all[id].ParentID {
					if id == g.ID {
						return ErrCycle
					}
					seen[id] = true
					if all[id] == nil {
						break
					}
				}
				if depthOf(all, p.ID)+heightOf(all, g.ID) > maxDepth {
					return ErrTooDeep
				}
				parentID = p.ID
			}
			set["parent_id"] = parentID
			g.ParentID = parentID
		}
		if len(set) == 0 {
			return nil
		}
		return tx.Model(&Group{}).Where("id = ?", g.ID).Updates(set).Error
	})
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// DeleteGroup removes a group and its memberships. ErrHasChildren while groups are nested
// under it.
func (s *Store) DeleteGroup(ctx context.Context, name string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		var g Group
		if err := tx.Take(&g, "realm = ? AND name = ?", s.realm, name).Error; err != nil {
			return notFound(err)
		}
		if has, err := exists(tx.Model(&Group{}).Where("realm = ? AND parent_id = ?", s.realm, g.ID)); err != nil || has {
			if err == nil {
				err = ErrHasChildren
			}
			return err
		}
		if err := deleteSCIMGroup(tx, g.ID); err != nil {
			return err
		}
		if err := tx.Where("group_id = ?", g.ID).Delete(&groupMember{}).Error; err != nil {
			return err
		}
		return tx.Where("id = ?", g.ID).Delete(&Group{}).Error
	})
}

// userInRealm checks that a user exists in the store's realm (ErrNotFound otherwise).
func (s *Store) userInRealm(tx *gorm.DB, userID string) error {
	ok, err := exists(tx.Model(&User{}).Where("id = ? AND realm = ?", userID, s.realm))
	if err == nil && !ok {
		err = ErrNotFound
	}
	return err
}

// AddGroupMember adds a user to a group. Adding a member again changes nothing.
func (s *Store) AddGroupMember(ctx context.Context, name, userID string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		var g Group
		if err := tx.Take(&g, "realm = ? AND name = ?", s.realm, name).Error; err != nil {
			return notFound(err)
		}
		if err := s.userInRealm(tx, userID); err != nil {
			return err
		}
		return tx.Omit(clause.Associations).Clauses(clause.OnConflict{DoNothing: true}).
			Create(&groupMember{GroupID: g.ID, UserID: userID, CreatedAt: now()}).Error
	})
}

// RemoveGroupMember takes a user out of a group; false if they weren't in it.
func (s *Store) RemoveGroupMember(ctx context.Context, name, userID string) (bool, error) {
	g, err := s.GroupByName(ctx, name)
	if err != nil {
		return false, err
	}
	res := s.q(ctx).Where("group_id = ? AND user_id = ?", g.ID, userID).Delete(&groupMember{})
	return res.RowsAffected > 0, res.Error
}

// GroupMembers lists a group's direct members.
func (s *Store) GroupMembers(ctx context.Context, name string) ([]*User, error) {
	g, err := s.GroupByName(ctx, name)
	if err != nil {
		return nil, err
	}
	out := []*User{}
	return out, s.q(ctx).Where("realm = ? AND id IN (?)", s.realm, s.q(ctx).Model(&groupMember{}).Select("user_id").Where("group_id = ?", g.ID)).
		Order("email").Find(&out).Error
}

// UserGroupIDs lists the IDs of the groups a user is a direct member of.
func (s *Store) UserGroupIDs(ctx context.Context, userID string) ([]string, error) {
	var ids []string
	return ids, s.q(ctx).Model(&groupMember{}).Where("user_id = ?", userID).Order("group_id").Pluck("group_id", &ids).Error
}

// ---- role assignments ------------------------------------------------------------------

// RoleAssignment gives a user a role directly. Target says whose role: "" for a realm
// role, "client:<client_id>" or "resource:<url>".
type RoleAssignment struct {
	UserID    string `gorm:"column:user_id;primaryKey" json:"-"`
	Target    string `gorm:"column:target;primaryKey" json:"target,omitempty"`
	Role      string `gorm:"column:role;primaryKey" json:"role"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
	OwnedByUser
}

func (RoleAssignment) TableName() string { return "user_roles" }

// AssignRole gives a user a role. Assigning it again changes nothing.
func (s *Store) AssignRole(ctx context.Context, userID, target, role string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		if err := s.userInRealm(tx, userID); err != nil {
			return err
		}
		return tx.Omit(clause.Associations).Clauses(clause.OnConflict{DoNothing: true}).
			Create(&RoleAssignment{UserID: userID, Target: target, Role: role, CreatedAt: now()}).Error
	})
}

// UnassignRole takes a role assignment away; false if there was none.
func (s *Store) UnassignRole(ctx context.Context, userID, target, role string) (bool, error) {
	res := s.q(ctx).Where("user_id = ? AND target = ? AND role = ? AND user_id IN (?)", userID, target, role,
		s.q(ctx).Model(&User{}).Select("id").Where("realm = ?", s.realm)).Delete(&RoleAssignment{})
	return res.RowsAffected > 0, res.Error
}

// RoleAssignments lists the roles assigned to a user.
func (s *Store) RoleAssignments(ctx context.Context, userID string) ([]*RoleAssignment, error) {
	out := []*RoleAssignment{}
	return out, s.q(ctx).Where("user_id = ?", userID).Order("target, role").Find(&out).Error
}

// ---- custom attributes -----------------------------------------------------------------

// UserAttribute is one custom attribute value of a user, as JSON (checked against the
// attribute's type by the caller).
type UserAttribute struct {
	UserID    string          `gorm:"column:user_id;primaryKey" json:"-"`
	Name      string          `gorm:"column:name;primaryKey" json:"name"`
	Value     json.RawMessage `gorm:"column:value;not null;serializer:json;type:text" json:"value"`
	UpdatedAt int64           `gorm:"column:updated_at;not null;autoUpdateTime:false" json:"updated_at"`
	OwnedByUser
}

func (UserAttribute) TableName() string { return "user_attributes" }

// UserAttributes lists a user's attribute values, by name.
func (s *Store) UserAttributes(ctx context.Context, userID string) ([]*UserAttribute, error) {
	out := []*UserAttribute{}
	return out, s.q(ctx).Where("user_id = ?", userID).Order("name").Find(&out).Error
}

// SetUserAttributes sets some of a user's attribute values and removes others, together.
func (s *Store) SetUserAttributes(ctx context.Context, userID string, set []*UserAttribute, remove []string) error {
	return s.tx(ctx, func(tx *gorm.DB) error {
		if err := s.userInRealm(tx, userID); err != nil {
			return err
		}
		t := now()
		for _, a := range set {
			row := &UserAttribute{UserID: userID, Name: a.Name, Value: a.Value, UpdatedAt: t}
			if err := tx.Omit(clause.Associations).Clauses(upsert([]string{"user_id", "name"}, "value", "updated_at")).Create(row).Error; err != nil {
				return err
			}
		}
		if len(remove) > 0 {
			return tx.Where("user_id = ? AND name IN ?", userID, remove).Delete(&UserAttribute{}).Error
		}
		return nil
	})
}

// ---- upstream claims -------------------------------------------------------------------

// UpstreamClaims returns the claims kept from the user's latest sign-in through a provider
// (only upstream, unless it is ""): a JSON object, or nil.
func (s *Store) UpstreamClaims(ctx context.Context, userID, upstream string) (json.RawMessage, error) {
	q := s.q(ctx).Where("user_id = ? AND realm = ? AND claims <> ''", userID, s.realm)
	if upstream != "" {
		q = q.Where("upstream = ?", upstream)
	}
	var id Identity
	err := q.Order("last_login_at DESC").Take(&id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(id.Claims), nil
}

// KeepClaims picks the claims a configuration keeps out of a provider's claims: a JSON
// object of at most 16 KiB, or "" when none is kept.
func KeepClaims(raw json.RawMessage, keep []string) string {
	if len(keep) == 0 || len(raw) == 0 {
		return ""
	}
	// The provider's claims are whatever it sends: an object of arbitrary members.
	var all map[string]json.RawMessage
	if json.Unmarshal(raw, &all) != nil {
		return ""
	}
	out := map[string]json.RawMessage{}
	size := 0
	keys := slices.Clone(keep)
	slices.Sort(keys)
	for _, k := range keys {
		v, ok := all[k]
		if !ok || len(v) > 4096 || strings.TrimSpace(string(v)) == "null" {
			continue
		}
		if size += len(k) + len(v); size > 16<<10 {
			break
		}
		out[k] = v
	}
	if len(out) == 0 {
		return ""
	}
	b, _ := json.Marshal(out)
	return string(b)
}
