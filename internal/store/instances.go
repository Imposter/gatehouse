package store

import (
	"context"

	"gorm.io/gorm/clause"
)

// Running servers. Each `gatehouse serve` process records itself here every
// InstanceHeartbeat, so the console can tell when the instances sharing a database run
// different configurations (or versions). Instances are per process, not per realm: the
// table has no realm, and every realm's store reads and writes the same rows.

// Instance is one running server.
type Instance struct {
	// ID is random, chosen when the process starts.
	ID       string `gorm:"column:id;primaryKey" json:"id"`
	Hostname string `gorm:"column:hostname;not null;default:''" json:"hostname"`
	Version  string `gorm:"column:version;not null;default:''" json:"version"`
	// ConfigHash is the SHA-256 (hex) of the config file's bytes as last applied: the
	// hash the reloader computes. Secrets read from other files are not part of it.
	ConfigHash string `gorm:"column:config_hash;not null;default:''" json:"config_hash"`
	StartedAt  int64  `gorm:"column:started_at;not null" json:"started_at"`
	SeenAt     int64  `gorm:"column:seen_at;not null;index:instances_seen" json:"seen_at"`
}

func (Instance) TableName() string { return "instances" }

// InstanceForgottenAfter is how long an instance not seen stays recorded (Prune deletes
// it then).
const InstanceForgottenAfter = 86400 // seconds

// Heartbeat records the instance as seen now (SeenAt is set here).
func (s *Store) Heartbeat(ctx context.Context, in *Instance) error {
	row := *in
	row.SeenAt = now()
	return s.q(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"hostname", "version", "config_hash", "seen_at"}),
	}).Create(&row).Error
}

// Instances lists the instances seen at or after since (Unix seconds), first started first.
func (s *Store) Instances(ctx context.Context, since int64) ([]*Instance, error) {
	var out []*Instance
	err := s.q(ctx).Where("seen_at >= ?", since).Order("started_at, id").Find(&out).Error
	return out, err
}

// RemoveInstance forgets an instance (when it stops).
func (s *Store) RemoveInstance(ctx context.Context, id string) error {
	return s.q(ctx).Where("id = ?", id).Delete(&Instance{}).Error
}
