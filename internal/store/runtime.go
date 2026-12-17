package store

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Runtime-managed configuration (clients, resources and realm roles defined through the
// admin API and the CLI): each entity's definition as JSON, and a version per realm that
// every change bumps, so each instance notices a change by reading one row.

// ConfigEntity is one runtime-defined client, resource or role. Spec is its definition in
// the config file's shape, as JSON (never with a secret); SecretHash is the client's (or
// the resource's introspection) secret's hash, "sha256:<hex>", or "".
type ConfigEntity struct {
	Realm      string `gorm:"column:realm;primaryKey" json:"-"`
	Kind       string `gorm:"column:kind;primaryKey" json:"kind"`
	Name       string `gorm:"column:name;primaryKey" json:"name"`
	Spec       string `gorm:"column:spec;not null;type:text" json:"-"`
	SecretHash string `gorm:"column:secret_hash;not null;default:''" json:"-"`
	CreatedAt  int64  `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
	UpdatedAt  int64  `gorm:"column:updated_at;not null;autoUpdateTime:false" json:"updated_at"`
	CreatedBy  string `gorm:"column:created_by;not null;default:''" json:"created_by"`
	UpdatedBy  string `gorm:"column:updated_by;not null;default:''" json:"updated_by"`
}

func (ConfigEntity) TableName() string { return "config_entities" }

type configVersion struct {
	Realm   string `gorm:"column:realm;primaryKey"`
	Version int64  `gorm:"column:version;not null"`
}

func (configVersion) TableName() string { return "config_versions" }

// ErrStale is a change made against a version of the runtime configuration that is no
// longer the current one: another change came first. Read it again and retry.
var ErrStale = errors.New("the runtime configuration changed meanwhile")

// ConfigVersion is the realm's runtime configuration version (0 before any change).
func (s *Store) ConfigVersion(ctx context.Context) (int64, error) {
	var v configVersion
	err := s.q(ctx).Take(&v, "realm = ?", s.realm).Error
	if errors.Is(notFound(err), ErrNotFound) {
		return 0, nil
	}
	return v.Version, err
}

// ConfigState is the realm's runtime configuration: its version and every entity, read
// together.
func (s *Store) ConfigState(ctx context.Context) (version int64, entities []*ConfigEntity, err error) {
	err = s.tx(ctx, func(tx *gorm.DB) error {
		var v configVersion
		if err := tx.Take(&v, "realm = ?", s.realm).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		version, entities = v.Version, nil
		return tx.Where("realm = ?", s.realm).Order("kind, name").Find(&entities).Error
	})
	return version, entities, err
}

// ConfigChange is a change to one entity: Put creates (Create) or replaces it, nil deletes it.
type ConfigChange struct {
	Kind, Name string
	Put        *ConfigEntity
	Create     bool
	By         string
}

// ChangeConfig applies a change made against version expect, and returns the new
// version. ErrStale: the version is no longer expect. ErrConflict: creating an entity
// that exists. ErrNotFound: replacing or deleting one that doesn't.
func (s *Store) ChangeConfig(ctx context.Context, expect int64, c ConfigChange) (int64, error) {
	var next int64
	err := s.tx(ctx, func(tx *gorm.DB) error {
		var v configVersion
		if err := tx.Take(&v, "realm = ?", s.realm).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if v.Version != expect {
			return ErrStale
		}
		t := time.Now().Unix()
		key := "realm = ? AND kind = ? AND name = ?"
		switch {
		case c.Put != nil && c.Create:
			e := *c.Put
			e.Realm, e.Kind, e.Name, e.CreatedAt, e.UpdatedAt, e.CreatedBy, e.UpdatedBy = s.realm, c.Kind, c.Name, t, t, c.By, c.By
			res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&e)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return ErrConflict
			}
		case c.Put != nil:
			res := tx.Model(&ConfigEntity{}).Where(key, s.realm, c.Kind, c.Name).
				Updates(map[string]any{"spec": c.Put.Spec, "secret_hash": c.Put.SecretHash, "updated_at": t, "updated_by": c.By})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return ErrNotFound
			}
		default:
			res := tx.Where(key, s.realm, c.Kind, c.Name).Delete(&ConfigEntity{})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return ErrNotFound
			}
		}
		next = v.Version + 1
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "realm"}}, DoUpdates: clause.AssignmentColumns([]string{"version"})}).
			Create(&configVersion{Realm: s.realm, Version: next}).Error
	})
	return next, err
}
