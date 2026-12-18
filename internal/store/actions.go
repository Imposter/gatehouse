package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"slices"
	"strings"
)

// ActionList is a user's required actions, stored as a comma-separated list.
type ActionList []string

func (a ActionList) Value() (driver.Value, error) { return strings.Join(a, ","), nil }

func (a *ActionList) Scan(v any) error {
	var s string
	switch x := v.(type) {
	case nil:
	case string:
		s = x
	case []byte:
		s = string(x)
	default:
		return errors.New("required_actions: unexpected type")
	}
	*a = nil
	for _, f := range strings.Split(s, ",") {
		if f != "" {
			*a = append(*a, f)
		}
	}
	return nil
}

// GormDataType stores the list as text.
func (ActionList) GormDataType() string { return "text" }

// SetRequiredActions replaces a user's required actions.
func (s *Store) SetRequiredActions(ctx context.Context, userID string, actions []string) error {
	res := s.q(ctx).Model(&User{}).Where("id = ? AND realm = ?", userID, s.realm).Update("required_actions", ActionList(actions))
	if res.Error == nil && res.RowsAffected == 0 {
		return ErrNotFound
	}
	return res.Error
}

// DropRequiredActions removes the given actions from a user's list, if they are on it.
func (s *Store) DropRequiredActions(ctx context.Context, userID string, done ...string) error {
	u, err := s.User(ctx, userID)
	if err != nil {
		return err
	}
	left := slices.DeleteFunc(slices.Clone(u.RequiredActions), func(a string) bool { return slices.Contains(done, a) })
	if len(left) == len(u.RequiredActions) {
		return nil
	}
	return s.SetRequiredActions(ctx, userID, left)
}

// AcceptTerms records that the user accepted this version of the terms, at the unix time at.
func (s *Store) AcceptTerms(ctx context.Context, userID, version string, at int64) error {
	return s.q(ctx).Model(&User{}).Where("id = ? AND realm = ?", userID, s.realm).
		Updates(map[string]any{"terms_version": version, "terms_accepted_at": at}).Error
}
