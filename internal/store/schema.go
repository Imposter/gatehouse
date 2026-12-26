package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-gormigrate/gormigrate/v2"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	sqlitedrv "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Supported database systems.
const (
	SQLite   = "sqlite"
	Postgres = "postgres"
)

// IsPostgresURL reports whether a database setting names a PostgreSQL server rather than a
// SQLite file.
func IsPostgresURL(database string) bool {
	return strings.HasPrefix(database, "postgres://") || strings.HasPrefix(database, "postgresql://")
}

// Open opens the database and brings its schema up to date. database is a SQLite file path
// (created if needed), ":memory:", or a PostgreSQL URL (postgres://user:pass@host/db).
func Open(database string) (*Store, error) { return open(database, true) }

// open is Open, optionally without migrating (for tests that build old databases).
func open(database string, migrate bool) (*Store, error) {
	var dialector gorm.Dialector
	kind := SQLite
	if IsPostgresURL(database) {
		kind = Postgres
		dialector = postgres.New(postgres.Config{DSN: database})
	} else {
		if database != ":memory:" {
			if err := os.MkdirAll(filepath.Dir(database), 0o700); err != nil {
				return nil, err
			}
			// Processes opening one SQLite file together (the server and a CLI command, say)
			// set it up one at a time, through a lock file beside it: switching a new file to
			// WAL fails at once rather than waiting, and so would a race to create the schema.
			if migrate {
				unlock, err := lockFile(database + ".lock")
				if err != nil {
					return nil, err
				}
				defer unlock()
			}
		}
		dsn := "file:" + database + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
		// GORM's SQLite dialect, over the pure-Go modernc.org/sqlite driver (no cgo).
		dialector = sqlite.Dialector{DriverName: "sqlite", DSN: dsn}
	}
	db, err := gorm.Open(dialector, &gorm.Config{
		// Queries carry token hashes and personal data: never log them.
		Logger: logger.Discard,
		// Every multi-statement change runs in s.tx; single statements need no transaction.
		SkipDefaultTransaction: true,
		// Associations exist only to declare cascading foreign keys; never write through them.
		FullSaveAssociations: false,
	})
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	if kind == SQLite {
		// SQLite has one writer; a single connection serializes access without lock errors
		// and is plenty for an identity server.
		sqlDB.SetMaxOpenConns(1)
	} else {
		sqlDB.SetMaxOpenConns(20)
		sqlDB.SetMaxIdleConns(5)
		sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	}
	s := &Store{db: db, kind: kind, realm: DefaultRealm, accounts: &accountLocks{}}
	if !migrate {
		return s, nil
	}
	if err := s.migrate(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if kind == SQLite && database != ":memory:" {
		// The database holds hashes, sessions and personal data: owner only.
		for _, f := range []string{database, database + "-wal", database + "-shm"} {
			os.Chmod(f, 0o600)
		}
	}
	return s, nil
}

// Kind is the database system: SQLite or Postgres.
func (s *Store) Kind() string { return s.kind }

func (s *Store) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// SQLStats are the connection pool's statistics.
func (s *Store) SQLStats() (sql.DBStats, bool) {
	sqlDB, err := s.db.DB()
	if err != nil {
		return sql.DBStats{}, false
	}
	return sqlDB.Stats(), true
}

// MigrationsCurrent reports whether every migration this build knows is recorded as
// applied: false while another instance is still migrating, or when an older build runs
// against a newer schema's database (then the count is more, which is fine).
func (s *Store) MigrationsCurrent(ctx context.Context) (bool, error) {
	ids := make([]string, len(migrations))
	for i, m := range migrations {
		ids[i] = m.ID
	}
	var n int64
	if err := s.q(ctx).Table(versionTable).Where("id IN ?", ids).Count(&n).Error; err != nil {
		return false, err
	}
	return n == int64(len(ids)), nil
}

// DB is the underlying GORM handle, for tests and tools that need to reach past the store.
func (s *Store) DB() *gorm.DB { return s.db }

// ---- migrations --------------------------------------------------------------------------

// versionTable records the migrations applied (gormigrate's table).
const versionTable = "gatehouse_migrations"

// migrations is every schema change after the initial schema, in order. A fresh database is
// created from the models in one step and gets all of these marked as applied; an existing
// one runs those it hasn't recorded. Never edit one that has shipped: append a new one, and
// change the model in models.go to match. Each migration defines the shape it needs locally
// (a struct, or Migrator calls with column names) rather than using the current models, so it
// keeps doing the same thing as the models change.
var migrations = []*gormigrate.Migration{
	{
		// The first GORM version (04582cb) created tables without their reference to users,
		// so deleting a user left their rows behind. Delete those rows, then add the
		// references. Databases that already have them (fresh ones, and those the earlier
		// hand-written migrations built) are left as they are.
		ID:      "007_user_references",
		Migrate: addUserReferences,
	},
	{
		// New links end a user's earlier ones of the same kind (CreateEmailToken). Without
		// an index that update scans the table, and on PostgreSQL concurrent links for
		// different users then conflict.
		ID: "008_email_tokens_user",
		Migrate: func(tx *gorm.DB) error {
			return tx.Exec(`CREATE INDEX IF NOT EXISTS email_tokens_user ON email_tokens (user_id, kind)`).Error
		},
	},
	{
		// Realms (tenants): a realm column on the tables that need one, every existing row
		// in realm "default", and a provider sign-in unique per realm (schema_realms.go).
		ID:      "009_realms",
		Migrate: addRealms,
	},
	{
		// JWT IDs remembered until they expire: client assertions (private_key_jwt) are
		// used once, and revoked client-credentials access tokens stay revoked.
		ID: "010_jtis",
		Migrate: func(tx *gorm.DB) error {
			type jti010 struct {
				KeyHash   string `gorm:"column:key_hash;primaryKey"`
				Realm     string `gorm:"column:realm;not null"`
				Kind      string `gorm:"column:kind;not null"`
				ExpiresAt int64  `gorm:"column:expires_at;not null;index:jtis_expires"`
			}
			return tx.Table("jtis").AutoMigrate(&jti010{})
		},
	},
	{
		// Account emails wait in the database until they are sent (outbox.go), instead of
		// in each instance's memory. Each realm's worker sends its own realm's mail.
		ID: "011_mail_outbox",
		Migrate: func(tx *gorm.DB) error {
			type mailOutbox struct {
				ID           int64  `gorm:"column:id;primaryKey;autoIncrement;index:mail_outbox_recipient,priority:3"`
				Realm        string `gorm:"column:realm;not null;index:mail_outbox_recipient,priority:1"`
				Recipient    string `gorm:"column:recipient;not null;index:mail_outbox_recipient,priority:2"`
				Body         []byte `gorm:"column:body;not null"`
				Attempts     int    `gorm:"column:attempts;not null;default:0"`
				NextAt       int64  `gorm:"column:next_at;not null;index:mail_outbox_next"`
				ClaimedUntil int64  `gorm:"column:claimed_until;not null;default:0"`
				Claim        string `gorm:"column:claim;not null;default:''"`
				CreatedAt    int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
				ExpiresAt    int64  `gorm:"column:expires_at;not null"`
			}
			return tx.Table("mail_outbox").Migrator().CreateTable(&mailOutbox{})
		},
	},
	{
		// Device authorizations (RFC 8628).
		ID: "012_device_codes",
		Migrate: func(tx *gorm.DB) error {
			type device012 struct {
				DeviceHash   string   `gorm:"column:device_hash;primaryKey"`
				Realm        string   `gorm:"column:realm;not null"`
				UserCodeHash string   `gorm:"column:user_code_hash;not null;uniqueIndex:device_codes_user_code"`
				ClientID     string   `gorm:"column:client_id;not null"`
				Scopes       []string `gorm:"column:scopes;not null;serializer:json;type:text"`
				Resource     string   `gorm:"column:resource;not null;default:''"`
				Interval     int64    `gorm:"column:interval_seconds;not null"`
				LastPolledAt int64    `gorm:"column:last_polled_at;not null;default:0"`
				CreatedAt    int64    `gorm:"column:created_at;not null;autoCreateTime:false"`
				ExpiresAt    int64    `gorm:"column:expires_at;not null;index:device_codes_expires"`
				Status       string   `gorm:"column:status;not null"`
				UserID       string   `gorm:"column:user_id;not null;default:'';index:device_codes_user"`
				SessionHash  string   `gorm:"column:session_hash;not null;default:''"`
				AuthTime     int64    `gorm:"column:auth_time;not null;default:0"`
				AMR          string   `gorm:"column:amr;not null;default:''"`
				UsedAt       *int64   `gorm:"column:used_at"`
				GrantID      string   `gorm:"column:grant_id;not null;default:''"`
			}
			return tx.Table("device_codes").AutoMigrate(&device012{})
		},
	},
	{
		// DPoP (RFC 9449): a code bound to a key by dpop_jkt, and a public client's refresh
		// tokens (its grant) bound to the key it first used.
		ID: "013_dpop_jkt",
		Migrate: func(tx *gorm.DB) error {
			for _, t := range []string{"auth_codes", "grants"} {
				if tx.Migrator().HasColumn(t, "dpop_jkt") {
					continue
				}
				if err := tx.Exec(`ALTER TABLE ` + t + ` ADD COLUMN dpop_jkt TEXT NOT NULL DEFAULT ''`).Error; err != nil {
					return fmt.Errorf("%s: %w", t, err)
				}
			}
			return nil
		},
	},
	{
		// OpenID Connect Back-Channel Logout: the clients each session handed ID tokens to,
		// and the queue of notifications to clients (logout tokens, and CIBA pings).
		ID: "014_backchannel_logout",
		Migrate: func(tx *gorm.DB) error {
			type rpSession014 struct {
				SessionHash string `gorm:"column:session_hash;primaryKey"`
				ClientID    string `gorm:"column:client_id;primaryKey"`
				Realm       string `gorm:"column:realm;not null"`
				UserID      string `gorm:"column:user_id;not null;index:rp_sessions_user"`
				SID         string `gorm:"column:sid;primaryKey"`
				CreatedAt   int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
			}
			type outbox014 struct {
				ID           int64  `gorm:"column:id;primaryKey;autoIncrement"`
				Realm        string `gorm:"column:realm;not null;index:backchannel_outbox_due,priority:1"`
				Kind         string `gorm:"column:kind;not null"`
				ClientID     string `gorm:"column:client_id;not null"`
				Subject      string `gorm:"column:subject;not null;default:''"`
				SID          string `gorm:"column:sid;not null;default:''"`
				Body         []byte `gorm:"column:body"`
				Attempts     int    `gorm:"column:attempts;not null;default:0"`
				NextAt       int64  `gorm:"column:next_at;not null;index:backchannel_outbox_due,priority:2"`
				ClaimedUntil int64  `gorm:"column:claimed_until;not null;default:0"`
				Claim        string `gorm:"column:claim;not null;default:''"`
				CreatedAt    int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
				ExpiresAt    int64  `gorm:"column:expires_at;not null"`
			}
			if err := tx.Table("rp_sessions").AutoMigrate(&rpSession014{}); err != nil {
				return err
			}
			return tx.Table("backchannel_outbox").AutoMigrate(&outbox014{})
		},
	},
	{
		// Client-initiated backchannel authentication (OpenID Connect CIBA) requests.
		ID: "015_ciba_requests",
		Migrate: func(tx *gorm.DB) error {
			type ciba015 struct {
				IDHash         string   `gorm:"column:id_hash;primaryKey"`
				Realm          string   `gorm:"column:realm;not null"`
				ClientID       string   `gorm:"column:client_id;not null"`
				UserID         string   `gorm:"column:user_id;not null;default:'';index:ciba_requests_user"`
				Scopes         []string `gorm:"column:scopes;not null;serializer:json;type:text"`
				Resource       string   `gorm:"column:resource;not null;default:''"`
				BindingMessage string   `gorm:"column:binding_message;not null;default:''"`
				Mode           string   `gorm:"column:mode;not null"`
				Notify         []byte   `gorm:"column:notify"`
				Interval       int64    `gorm:"column:interval_seconds;not null"`
				LastPolledAt   int64    `gorm:"column:last_polled_at;not null;default:0"`
				CreatedAt      int64    `gorm:"column:created_at;not null;autoCreateTime:false"`
				ExpiresAt      int64    `gorm:"column:expires_at;not null;index:ciba_requests_expires"`
				Status         string   `gorm:"column:status;not null"`
				SessionHash    string   `gorm:"column:session_hash;not null;default:''"`
				AuthTime       int64    `gorm:"column:auth_time;not null;default:0"`
				AMR            string   `gorm:"column:amr;not null;default:''"`
				UsedAt         *int64   `gorm:"column:used_at"`
				GrantID        string   `gorm:"column:grant_id;not null;default:''"`
			}
			return tx.Table("ciba_requests").AutoMigrate(&ciba015{})
		},
	},
	{
		// A user's chosen language for the UI and account emails.
		ID: "017_user_locale",
		Migrate: func(tx *gorm.DB) error {
			if tx.Migrator().HasColumn("users", "locale") {
				return nil
			}
			return tx.Exec(`ALTER TABLE users ADD COLUMN locale TEXT NOT NULL DEFAULT ''`).Error
		},
	},
	{
		// Groups kept in the database, and their members.
		ID: "018_groups",
		Migrate: func(tx *gorm.DB) error {
			if err := tx.Migrator().CreateTable(&group018{}); err != nil {
				return err
			}
			return tx.Migrator().CreateTable(&member018{})
		},
	},
	{
		// Roles assigned to users directly.
		ID: "019_user_roles",
		Migrate: func(tx *gorm.DB) error {
			return tx.Migrator().CreateTable(&role019{})
		},
	},
	{
		// Custom user attributes, and the upstream claims claim mappers use.
		ID: "020_user_attributes",
		Migrate: func(tx *gorm.DB) error {
			if err := tx.Migrator().CreateTable(&attr020{}); err != nil {
				return err
			}
			if tx.Migrator().HasColumn("identities", "claims") {
				return nil
			}
			return tx.Exec(`ALTER TABLE identities ADD COLUMN claims TEXT NOT NULL DEFAULT ''`).Error
		},
	},
	{
		// Organizations, their members and invitations, and the organization a grant is for.
		ID: "021_organizations",
		Migrate: func(tx *gorm.DB) error {
			if err := tx.Migrator().CreateTable(&org021{}); err != nil {
				return err
			}
			if err := tx.Migrator().CreateTable(&member021{}); err != nil {
				return err
			}
			if err := tx.Migrator().CreateTable(&invite021{}); err != nil {
				return err
			}
			for _, t := range []string{"auth_codes", "grants"} {
				if tx.Migrator().HasColumn(t, "org_id") {
					continue
				}
				if err := tx.Exec(`ALTER TABLE ` + t + ` ADD COLUMN org_id TEXT NOT NULL DEFAULT ''`).Error; err != nil {
					return fmt.Errorf("%s: %w", t, err)
				}
			}
			return nil
		},
	},
	{
		// One-time codes (and sign-in links) sent by email or text message.
		ID: "022_login_codes",
		Migrate: func(tx *gorm.DB) error {
			type loginCode022 struct {
				Key           string `gorm:"column:key;primaryKey"`
				Realm         string `gorm:"column:realm;not null"`
				UserID        string `gorm:"column:user_id;not null;default:''"`
				Target        string `gorm:"column:target;not null;default:''"`
				CodeHash      string `gorm:"column:code_hash;not null"`
				LinkHash      string `gorm:"column:link_hash;not null;default:'';index:login_codes_link"`
				Attempts      int    `gorm:"column:attempts;not null;default:0"`
				CreatedAt     int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
				ExpiresAt     int64  `gorm:"column:expires_at;not null;index:login_codes_expires"`
				LinkExpiresAt int64  `gorm:"column:link_expires_at;not null;default:0"`
				UsedAt        *int64 `gorm:"column:used_at"`
			}
			return tx.Table("login_codes").AutoMigrate(&loginCode022{})
		},
	},
	{
		// A user's phone number, for codes by text message.
		ID: "023_user_phone",
		Migrate: func(tx *gorm.DB) error {
			type user023 struct {
				Phone         string `gorm:"column:phone;not null;default:''"`
				PhoneVerified bool   `gorm:"column:phone_verified;not null;default:false"`
			}
			m := tx.Table("users").Migrator()
			for _, f := range []string{"Phone", "PhoneVerified"} {
				if m.HasColumn(&user023{}, f) {
					continue
				}
				if err := m.AddColumn(&user023{}, f); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		// Required actions, and the terms a user accepted.
		ID: "024_required_actions",
		Migrate: func(tx *gorm.DB) error {
			type user024 struct {
				RequiredActions string `gorm:"column:required_actions;not null;default:''"`
				TermsVersion    string `gorm:"column:terms_version;not null;default:''"`
				TermsAcceptedAt int64  `gorm:"column:terms_accepted_at;not null;default:0"`
			}
			m := tx.Table("users").Migrator()
			for _, f := range []string{"RequiredActions", "TermsVersion", "TermsAcceptedAt"} {
				if m.HasColumn(&user024{}, f) {
					continue
				}
				if err := m.AddColumn(&user024{}, f); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		// How the user signed in for a grant, for its tokens' acr.
		ID: "025_grant_amr",
		Migrate: func(tx *gorm.DB) error {
			if tx.Migrator().HasColumn("grants", "amr") {
				return nil
			}
			return tx.Exec(`ALTER TABLE grants ADD COLUMN amr TEXT NOT NULL DEFAULT ''`).Error
		},
	},
	{
		// Webhook deliveries: the events queued for, and delivered to, webhooks.
		ID: "026_webhook_deliveries",
		Migrate: func(tx *gorm.DB) error {
			type webhook026 struct {
				ID            int64  `gorm:"column:id;primaryKey;autoIncrement"`
				Realm         string `gorm:"column:realm;not null;index:webhook_deliveries_due,priority:1;index:webhook_deliveries_log,priority:1"`
				WebhookID     string `gorm:"column:webhook_id;not null;index:webhook_deliveries_log,priority:2"`
				MsgID         string `gorm:"column:msg_id;not null;uniqueIndex:webhook_deliveries_msg"`
				EventType     string `gorm:"column:event_type;not null"`
				Payload       []byte `gorm:"column:payload;not null"`
				Status        string `gorm:"column:status;not null;index:webhook_deliveries_due,priority:2"`
				Attempts      int    `gorm:"column:attempts;not null;default:0"`
				NextAt        int64  `gorm:"column:next_at;not null;index:webhook_deliveries_due,priority:3"`
				ClaimedUntil  int64  `gorm:"column:claimed_until;not null;default:0"`
				Claim         string `gorm:"column:claim;not null;default:''"`
				LastAttemptAt int64  `gorm:"column:last_attempt_at;not null;default:0"`
				LastStatus    int    `gorm:"column:last_status;not null;default:0"`
				LastError     string `gorm:"column:last_error;not null;default:''"`
				DeliveredAt   int64  `gorm:"column:delivered_at;not null;default:0"`
				CreatedAt     int64  `gorm:"column:created_at;not null;autoCreateTime:false;index:webhook_deliveries_created"`
				ExpiresAt     int64  `gorm:"column:expires_at;not null"`
			}
			return tx.Table("webhook_deliveries").Migrator().CreateTable(&webhook026{})
		},
	},
	{
		// Runtime-managed clients, resources and roles, and the version each change bumps.
		ID: "027_config_entities",
		Migrate: func(tx *gorm.DB) error {
			type entity027 struct {
				Realm      string `gorm:"column:realm;primaryKey"`
				Kind       string `gorm:"column:kind;primaryKey"`
				Name       string `gorm:"column:name;primaryKey"`
				Spec       string `gorm:"column:spec;not null;type:text"`
				SecretHash string `gorm:"column:secret_hash;not null;default:''"`
				CreatedAt  int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
				UpdatedAt  int64  `gorm:"column:updated_at;not null;autoUpdateTime:false"`
				CreatedBy  string `gorm:"column:created_by;not null;default:''"`
				UpdatedBy  string `gorm:"column:updated_by;not null;default:''"`
			}
			type version027 struct {
				Realm   string `gorm:"column:realm;primaryKey"`
				Version int64  `gorm:"column:version;not null"`
			}
			if err := tx.Table("config_entities").Migrator().CreateTable(&entity027{}); err != nil {
				return err
			}
			return tx.Table("config_versions").Migrator().CreateTable(&version027{})
		},
	},
	{
		// The console user impersonating a session's user.
		ID: "028_session_impersonator",
		Migrate: func(tx *gorm.DB) error {
			if tx.Migrator().HasColumn("sessions", "impersonator_id") {
				return nil
			}
			return tx.Exec(`ALTER TABLE sessions ADD COLUMN impersonator_id TEXT NOT NULL DEFAULT ''`).Error
		},
	},
	{
		// Directory integration: the jobs one instance runs at a time (the LDAP sync), the
		// users a sync disabled, and the users and groups provisioned over SCIM.
		ID: "029_directory",
		Migrate: func(tx *gorm.DB) error {
			type job029 struct {
				Realm        string `gorm:"column:realm;primaryKey"`
				Name         string `gorm:"column:name;primaryKey"`
				ClaimedUntil int64  `gorm:"column:claimed_until;not null;default:0"`
				Claim        string `gorm:"column:claim;not null;default:''"`
				LastRunAt    int64  `gorm:"column:last_run_at;not null;default:0"`
				LastResult   string `gorm:"column:last_result;not null;default:''"`
				LastError    string `gorm:"column:last_error;not null;default:''"`
			}
			type disabled029 struct {
				UserID     string   `gorm:"column:user_id;primaryKey"`
				Provider   string   `gorm:"column:provider;not null"`
				DisabledAt int64    `gorm:"column:disabled_at;not null"`
				Owner      *user018 `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE"`
			}
			type scimUser029 struct {
				UserID      string   `gorm:"column:user_id;primaryKey"`
				Realm       string   `gorm:"column:realm;not null;uniqueIndex:scim_users_name,priority:1;index:scim_users_external,priority:1"`
				UserName    string   `gorm:"column:user_name;not null"`
				UserNameKey string   `gorm:"column:user_name_key;not null;uniqueIndex:scim_users_name,priority:2"`
				ExternalID  string   `gorm:"column:external_id;not null;default:'';index:scim_users_external,priority:2"`
				GivenName   string   `gorm:"column:given_name;not null;default:''"`
				FamilyName  string   `gorm:"column:family_name;not null;default:''"`
				ClientID    string   `gorm:"column:client_id;not null;default:''"`
				CreatedAt   int64    `gorm:"column:created_at;not null;autoCreateTime:false"`
				UpdatedAt   int64    `gorm:"column:updated_at;not null;autoUpdateTime:false"`
				Owner       *user018 `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE"`
			}
			type scimGroup029 struct {
				GroupID        string    `gorm:"column:group_id;primaryKey"`
				Realm          string    `gorm:"column:realm;not null;uniqueIndex:scim_groups_name,priority:1"`
				DisplayName    string    `gorm:"column:display_name;not null"`
				DisplayNameKey string    `gorm:"column:display_name_key;not null;uniqueIndex:scim_groups_name,priority:2"`
				ExternalID     string    `gorm:"column:external_id;not null;default:''"`
				ClientID       string    `gorm:"column:client_id;not null;default:''"`
				CreatedAt      int64     `gorm:"column:created_at;not null;autoCreateTime:false"`
				UpdatedAt      int64     `gorm:"column:updated_at;not null;autoUpdateTime:false"`
				Group          *group018 `gorm:"foreignKey:GroupID;references:ID;constraint:OnDelete:CASCADE"`
			}
			for name, m := range map[string]any{"directory_jobs": &job029{}, "directory_disabled": &disabled029{}, "scim_users": &scimUser029{}, "scim_groups": &scimGroup029{}} {
				if err := tx.Table(name).Migrator().CreateTable(m); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		// The admin console: users paged by creation, the audit log filtered by event (and
		// counted over a time range), user and client, and what a directory sync last did.
		ID: "030_admin_console",
		Migrate: func(tx *gorm.DB) error {
			for _, q := range []string{
				`CREATE INDEX IF NOT EXISTS users_realm_created ON users (realm, created_at, id)`,
				`CREATE INDEX IF NOT EXISTS audit_realm_event ON audit (realm, event, ts)`,
				`CREATE INDEX IF NOT EXISTS audit_realm_user ON audit (realm, user_id)`,
				`CREATE INDEX IF NOT EXISTS audit_realm_client ON audit (realm, client_id)`,
			} {
				if err := tx.Exec(q).Error; err != nil {
					return err
				}
			}
			if tx.Migrator().HasColumn("directory_jobs", "last_output") {
				return nil
			}
			return tx.Exec(`ALTER TABLE directory_jobs ADD COLUMN last_output TEXT NOT NULL DEFAULT ''`).Error
		},
	},
	{
		// The running servers, each with the configuration it runs (see instances.go).
		ID: "031_instances",
		Migrate: func(tx *gorm.DB) error {
			type instance031 struct {
				ID         string `gorm:"column:id;primaryKey"`
				Hostname   string `gorm:"column:hostname;not null;default:''"`
				Version    string `gorm:"column:version;not null;default:''"`
				ConfigHash string `gorm:"column:config_hash;not null;default:''"`
				StartedAt  int64  `gorm:"column:started_at;not null"`
				SeenAt     int64  `gorm:"column:seen_at;not null;index:instances_seen"`
			}
			return tx.Table("instances").Migrator().CreateTable(&instance031{})
		},
	},
	{
		// Emailed codes that sign someone new up (local.email_code.signup).
		ID: "032_signup_codes",
		Migrate: func(tx *gorm.DB) error {
			type loginCode032 struct {
				Signup bool `gorm:"column:signup;not null;default:false"`
			}
			m := tx.Table("login_codes").Migrator()
			if m.HasColumn(&loginCode032{}, "Signup") {
				return nil
			}
			return m.AddColumn(&loginCode032{}, "Signup")
		},
	},
	{
		// Provider tokens to revoke when an account is deleted (Sign in with Apple).
		ID: "033_upstream_tokens",
		Migrate: func(tx *gorm.DB) error {
			type identity033 struct {
				Token []byte `gorm:"column:token"`
			}
			type revocation033 struct {
				ID           string `gorm:"column:id;primaryKey"`
				Realm        string `gorm:"column:realm;not null"`
				Upstream     string `gorm:"column:upstream;not null"`
				Token        []byte `gorm:"column:token;not null"`
				Attempts     int    `gorm:"column:attempts;not null;default:0"`
				NextAt       int64  `gorm:"column:next_at;not null;index:upstream_revocations_next"`
				ClaimedUntil int64  `gorm:"column:claimed_until;not null;default:0"`
				Claim        string `gorm:"column:claim;not null;default:''"`
				ExpiresAt    int64  `gorm:"column:expires_at;not null"`
			}
			if m := tx.Table("identities").Migrator(); !m.HasColumn(&identity033{}, "Token") {
				if err := m.AddColumn(&identity033{}, "Token"); err != nil {
					return err
				}
			}
			return tx.Table("upstream_revocations").Migrator().CreateTable(&revocation033{})
		},
	},
	{
		// App attestation: the attested copies of apps, and the grants they must go on
		// proving themselves for.
		ID: "034_app_attestation",
		Migrate: func(tx *gorm.DB) error {
			type attested034 struct {
				Attested bool `gorm:"column:attested;not null;default:false"`
			}
			type appInstance034 struct {
				ID           string `gorm:"column:id;primaryKey"`
				Realm        string `gorm:"column:realm;not null"`
				ClientID     string `gorm:"column:client_id;not null"`
				Platform     string `gorm:"column:platform;not null"`
				App          string `gorm:"column:app;not null"`
				PublicKey    []byte `gorm:"column:public_key"`
				Counter      int64  `gorm:"column:counter;not null;default:0"`
				Serials      string `gorm:"column:serials;not null;default:''"`
				Certificates string `gorm:"column:certificates;not null;default:''"`
				Development  bool   `gorm:"column:development;not null;default:false"`
				CreatedAt    int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
				SeenAt       int64  `gorm:"column:seen_at;not null;index:app_instances_seen"`
			}
			for _, table := range []string{"auth_codes", "grants"} {
				if m := tx.Table(table).Migrator(); !m.HasColumn(&attested034{}, "Attested") {
					if err := m.AddColumn(&attested034{}, "Attested"); err != nil {
						return err
					}
				}
			}
			return tx.Table("app_instances").Migrator().CreateTable(&appInstance034{})
		},
	},
}

// The tables migrations 016 to 019 create, as they created them (with the references
// to the tables they name).

type group018 struct {
	ID          string `gorm:"column:id;primaryKey"`
	Realm       string `gorm:"column:realm;not null;uniqueIndex:user_groups_realm_name,priority:1"`
	Name        string `gorm:"column:name;not null;uniqueIndex:user_groups_realm_name,priority:2"`
	Description string `gorm:"column:description;not null;default:''"`
	ParentID    string `gorm:"column:parent_id;not null;default:'';index:user_groups_parent"`
	CreatedAt   int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
}

func (group018) TableName() string { return "user_groups" }

type user018 struct {
	ID string `gorm:"column:id;primaryKey"`
}

func (user018) TableName() string { return "users" }

type member018 struct {
	GroupID   string    `gorm:"column:group_id;primaryKey"`
	UserID    string    `gorm:"column:user_id;primaryKey;index:group_members_user"`
	CreatedAt int64     `gorm:"column:created_at;not null;autoCreateTime:false"`
	Group     *group018 `gorm:"foreignKey:GroupID;references:ID;constraint:OnDelete:CASCADE"`
	Owner     *user018  `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE"`
}

func (member018) TableName() string { return "group_members" }

type user019 struct {
	ID string `gorm:"column:id;primaryKey"`
}

func (user019) TableName() string { return "users" }

type role019 struct {
	UserID    string   `gorm:"column:user_id;primaryKey"`
	Target    string   `gorm:"column:target;primaryKey"`
	Role      string   `gorm:"column:role;primaryKey"`
	CreatedAt int64    `gorm:"column:created_at;not null;autoCreateTime:false"`
	Owner     *user019 `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE"`
}

func (role019) TableName() string { return "user_roles" }

type user020 struct {
	ID string `gorm:"column:id;primaryKey"`
}

func (user020) TableName() string { return "users" }

type attr020 struct {
	UserID    string   `gorm:"column:user_id;primaryKey"`
	Name      string   `gorm:"column:name;primaryKey"`
	Value     string   `gorm:"column:value;not null;type:text"`
	UpdatedAt int64    `gorm:"column:updated_at;not null;autoUpdateTime:false"`
	Owner     *user020 `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE"`
}

func (attr020) TableName() string { return "user_attributes" }

type org021 struct {
	ID        string `gorm:"column:id;primaryKey"`
	Realm     string `gorm:"column:realm;not null;uniqueIndex:organizations_realm_slug,priority:1"`
	Slug      string `gorm:"column:slug;not null;uniqueIndex:organizations_realm_slug,priority:2"`
	Name      string `gorm:"column:name;not null"`
	Domains   string `gorm:"column:domains;not null;type:text"`
	Upstream  string `gorm:"column:upstream;not null;default:''"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
}

func (org021) TableName() string { return "organizations" }

type user021 struct {
	ID string `gorm:"column:id;primaryKey"`
}

func (user021) TableName() string { return "users" }

type member021 struct {
	OrgID     string   `gorm:"column:org_id;primaryKey"`
	UserID    string   `gorm:"column:user_id;primaryKey;index:org_members_user"`
	Role      string   `gorm:"column:role;not null"`
	Roles     string   `gorm:"column:roles;not null;type:text"`
	CreatedAt int64    `gorm:"column:created_at;not null;autoCreateTime:false"`
	Org       *org021  `gorm:"foreignKey:OrgID;references:ID;constraint:OnDelete:CASCADE"`
	Owner     *user021 `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE"`
}

func (member021) TableName() string { return "org_members" }

type invite021 struct {
	ID        string  `gorm:"column:id;primaryKey"`
	Realm     string  `gorm:"column:realm;not null"`
	OrgID     string  `gorm:"column:org_id;not null;index:org_invites_org"`
	Email     string  `gorm:"column:email;not null;index:org_invites_email"`
	Role      string  `gorm:"column:role;not null"`
	Roles     string  `gorm:"column:roles;not null;type:text"`
	InvitedBy string  `gorm:"column:invited_by;not null;default:''"`
	CreatedAt int64   `gorm:"column:created_at;not null;autoCreateTime:false"`
	ExpiresAt int64   `gorm:"column:expires_at;not null"`
	Org       *org021 `gorm:"foreignKey:OrgID;references:ID;constraint:OnDelete:CASCADE"`
}

func (invite021) TableName() string { return "org_invites" }

// addUserReferences is migration 007. The tables are listed here, not taken from the
// models, so the migration keeps doing the same thing as the models change.
func addUserReferences(tx *gorm.DB) error {
	tables := []string{"sessions", "grants", "consents", "identities", "passwords", "totp",
		"recovery_codes", "passkeys", "email_tokens", "login_throttle", "login_sources"}
	var missing []string
	for _, t := range tables {
		has, err := referencesUsers(tx, t)
		if err != nil {
			return err
		}
		if !has {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	orphans := func(tx *gorm.DB) error {
		for _, t := range append([]string{"auth_codes"}, tables...) {
			if err := tx.Exec(`DELETE FROM ` + t + ` WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = ` + t + `.user_id)`).Error; err != nil {
				return err
			}
		}
		return tx.Exec(`DELETE FROM refresh_tokens WHERE NOT EXISTS (SELECT 1 FROM grants g WHERE g.id = refresh_tokens.grant_id)`).Error
	}
	if tx.Dialector.Name() == Postgres {
		// Runs in gormigrate's transaction.
		if err := orphans(tx); err != nil {
			return err
		}
		for _, t := range missing {
			if err := tx.Exec(`ALTER TABLE ` + t + ` ADD CONSTRAINT fk_` + t + `_owner FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE`).Error; err != nil {
				return err
			}
		}
		return nil
	}
	// SQLite can't add a constraint to a table: rebuild each table with it, the way SQLite
	// documents (https://sqlite.org/lang_altertable.html#otheralter). Foreign keys are off
	// during the rebuild, so dropping the old table cascades nowhere, and checked at the end.
	// One pinned connection for the PRAGMA, the transaction and turning them back on.
	return tx.Connection(func(conn *gorm.DB) (err error) {
		conn = conn.Session(&gorm.Session{})
		if err := conn.Exec(`PRAGMA foreign_keys = OFF`).Error; err != nil {
			return err
		}
		defer func() {
			if on := conn.Exec(`PRAGMA foreign_keys = ON`).Error; on != nil && err == nil {
				err = fmt.Errorf("turning foreign keys back on: %w", on)
			}
		}()
		return conn.Transaction(func(tx *gorm.DB) error {
			return rebuildTables(tx, orphans, missing)
		})
	})
}

// rebuildTables is migration 007's work on SQLite, inside its transaction.
func rebuildTables(tx *gorm.DB, orphans func(*gorm.DB) error, missing []string) error {
	// With foreign keys on, dropping grants would delete every refresh token.
	var on int
	if err := tx.Raw(`PRAGMA foreign_keys`).Scan(&on).Error; err != nil {
		return err
	}
	if on != 0 {
		return errors.New("foreign keys are still on: not rebuilding tables")
	}
	if err := orphans(tx); err != nil {
		return err
	}
	for _, t := range missing {
		if err := rebuildWithUserReference(tx, t); err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
	}
	var broken []fkViolation
	if err := tx.Raw(`PRAGMA foreign_key_check`).Scan(&broken).Error; err != nil {
		return err
	}
	if len(broken) > 0 {
		return fmt.Errorf("%d rows reference missing rows after adding the references", len(broken))
	}
	return nil
}

// fkViolation is a row of SQLite's PRAGMA foreign_key_check: a row whose reference is
// missing.
type fkViolation struct {
	Table  string `gorm:"column:table"`
	RowID  *int64 `gorm:"column:rowid"` // null for a WITHOUT ROWID table
	Parent string `gorm:"column:parent"`
	FKID   int    `gorm:"column:fkid"`
}

// referencesUsers reports whether table t has a foreign key to users.
func referencesUsers(tx *gorm.DB, t string) (bool, error) {
	var n int64
	var err error
	if tx.Dialector.Name() == Postgres {
		err = tx.Raw(`SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND conrelid = to_regclass(?) AND confrelid = to_regclass('users')`, t).Scan(&n).Error
	} else {
		err = tx.Raw(`SELECT count(*) FROM pragma_foreign_key_list(?) WHERE "table" = 'users'`, t).Scan(&n).Error
	}
	return n > 0, err
}

// rebuildWithUserReference recreates SQLite table t (as GORM created it) with a cascading
// reference to users, keeping its rows and indexes.
func rebuildWithUserReference(tx *gorm.DB, t string) error {
	var ddl string
	if err := tx.Raw(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, t).Scan(&ddl).Error; err != nil {
		return err
	}
	var indexes []string
	if err := tx.Raw(`SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL`, t).Scan(&indexes).Error; err != nil {
		return err
	}
	prefix := "CREATE TABLE `" + t + "` ("
	end := strings.LastIndex(ddl, ")")
	if !strings.HasPrefix(ddl, prefix) || end < len(prefix) {
		return fmt.Errorf("the table's definition isn't the one Gatehouse created, so it can't add the reference to users itself: " +
			"delete the table's rows whose user is gone and recreate it with FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE, then start again")
	}
	tmp := t + "__007"
	create := "CREATE TABLE `" + tmp + "` (" + ddl[len(prefix):end] +
		",CONSTRAINT `fk_" + t + "_owner` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE" + ddl[end:]
	stmts := []string{
		create,
		"INSERT INTO `" + tmp + "` SELECT * FROM `" + t + "`",
		"DROP TABLE `" + t + "`",
		"ALTER TABLE `" + tmp + "` RENAME TO `" + t + "`",
	}
	for _, q := range append(stmts, indexes...) {
		if err := tx.Exec(q).Error; err != nil {
			return err
		}
	}
	return nil
}

// legacyVersion is the last version of the schema the earlier hand-written migrations built,
// which the models in models.go reproduce. Such a database is adopted as it is.
const legacyVersion = "006_wider_sources"

// migrate brings the schema up to date. On PostgreSQL the whole migration is one
// transaction holding a lock for the database's schema, so instances started together don't
// create the same tables at once: the others wait, then find nothing left to do. The lock
// is the transaction's, so it can't outlive it, even behind a pooler. On SQLite, open's
// lock file does the same.
func (s *Store) migrate() error {
	if s.kind != Postgres {
		return migrateOn(s.db, false)
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		// One key per schema, so deployments in other schemas of the database don't wait.
		const key = `hashtext('gatehouse/migrate/' || current_schema())`
		var got bool
		if err := tx.Raw(`SELECT pg_try_advisory_xact_lock(` + key + `)`).Scan(&got).Error; err != nil {
			return err
		}
		if !got {
			slog.Warn("waiting for another Gatehouse instance to finish migrating the database")
			if err := tx.Exec(`SET LOCAL lock_timeout = '5min'`).Error; err != nil {
				return err
			}
			if err := tx.Exec(`SELECT pg_advisory_xact_lock(` + key + `)`).Error; err != nil {
				return fmt.Errorf("waiting for another instance's migration: %w", err)
			}
		}
		return migrateOn(tx, false) // already in a transaction
	})
}

// migrateOn runs the migrations on db, each in a transaction of its own if inTx.
func migrateOn(db *gorm.DB, inTx bool) error {
	if err := adoptLegacy(db); err != nil {
		return err
	}
	m := gormigrate.New(db, &gormigrate.Options{
		TableName:      versionTable,
		IDColumnName:   "id",
		IDColumnSize:   255,
		UseTransaction: inTx,
	}, migrations)
	m.InitSchema(func(tx *gorm.DB) error {
		return tx.AutoMigrate(models...)
	})
	return m.Migrate()
}

// adoptLegacy marks a database built by the earlier migrations (recorded in
// schema_migrations) as having the initial schema, so InitSchema doesn't run on it. A
// schema_migrations table with no Gatehouse tables beside it belongs to another program
// sharing the database, and is left alone.
func adoptLegacy(db *gorm.DB) error {
	mg := db.Migrator()
	if !mg.HasTable("schema_migrations") || !mg.HasTable("users") || mg.HasTable(versionTable) {
		return nil
	}
	var n int64
	if err := db.Table("schema_migrations").Where("version = ?", legacyVersion).Count(&n).Error; err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("this database was created by an older Gatehouse and is not at schema %s: upgrade it with that release first", legacyVersion)
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`CREATE TABLE ` + versionTable + ` (id VARCHAR(255) PRIMARY KEY)`).Error; err != nil {
			return err
		}
		// gormigrate's mark for "the initial schema exists", then every later migration is
		// still to run.
		return tx.Exec(`INSERT INTO `+versionTable+` (id) VALUES (?)`, "SCHEMA_INIT").Error
	})
}

// ---- transactions ----------------------------------------------------------------------

// tx runs fn in a transaction. On SQLite the single connection already serializes every
// transaction. On PostgreSQL the transaction is SERIALIZABLE, so read-then-write logic
// (guess counting, registration caps, one-time tokens) behaves as if transactions ran one at
// a time, and it is retried when PostgreSQL reports a serialization conflict. fn may run more
// than once, so it must set its results afresh each time.
func (s *Store) tx(ctx context.Context, fn func(tx *gorm.DB) error) error {
	return s.txAt(ctx, sql.LevelSerializable, fn)
}

// txAt is tx at the given isolation level on PostgreSQL (READ COMMITTED for a transaction
// that orders itself with row locks, see LoginIdentity), retried on serialization conflicts
// and deadlocks like tx. On SQLite it is tx.
func (s *Store) txAt(ctx context.Context, level sql.IsolationLevel, fn func(tx *gorm.DB) error) error {
	if s.kind != Postgres {
		return s.db.WithContext(ctx).Transaction(fn)
	}
	opts := &sql.TxOptions{Isolation: level}
	var err error
	for attempt := 0; attempt < txAttempts; attempt++ {
		err = s.db.WithContext(ctx).Transaction(fn, opts)
		if !retryable(err) || attempt == txAttempts-1 {
			return err
		}
		// Back off for a random time that grows with each attempt, so transactions that
		// conflicted don't meet again at the same moment.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(rand.Int64N(int64(attempt+1) * int64(10*time.Millisecond)))):
		}
	}
	return err
}

// txAccount is tx for guess counting and known networks, which read and then write one
// account's rows. On PostgreSQL it takes a lock on the account first, so transactions for
// the same account wait for each other instead of failing as serialization conflicts: a
// burst of guesses from many networks queues, and the owner's own sign-in still goes
// through. With that lock the transaction needs no more than READ COMMITTED (SERIALIZABLE
// would take its snapshot before the wait). Every read-then-write of login_throttle and
// login_sources runs in one of these; the other changes there are plain deletes. Email
// links use it too (CreateEmailToken): a user has at most one live link of each kind.
//
// Calls for one account also queue in the process before taking a connection, so a burst
// at one account holds at most one of the pool's connections per instance, and the
// database lock only orders instances against each other.
func (s *Store) txAccount(ctx context.Context, userID string, fn func(tx *gorm.DB) error) error {
	if s.kind != Postgres {
		return s.tx(ctx, fn)
	}
	release, err := s.accounts.acquire(ctx, userID)
	if err != nil {
		return err
	}
	defer release()
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext(?))`, "gatehouse/account/"+userID).Error; err != nil {
			return err
		}
		return fn(tx)
	}, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

// txReadCommitted runs fn in a transaction at READ COMMITTED on PostgreSQL, for bulk
// deletes that must not take part in serialization conflicts (see Prune). On SQLite it is tx.
func (s *Store) txReadCommitted(ctx context.Context, fn func(tx *gorm.DB) error) error {
	if s.kind != Postgres {
		return s.tx(ctx, fn)
	}
	return s.db.WithContext(ctx).Transaction(fn, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

// txInsert is tx for a transaction that creates a row another request may create at the
// same moment, such as the user and identity of a first sign-in with a provider account.
// When the other request wins (a unique violation), it runs again and finds that row. That
// row may be gone again by then (deleted beside it) and made anew by yet another request,
// so it runs again as often as tx would. (Beside a serializable request PostgreSQL reports
// most of these as serialization conflicts, which tx retries; beside one at READ COMMITTED,
// such as a sign-in, always as unique violations.)
func (s *Store) txInsert(ctx context.Context, fn func(tx *gorm.DB) error) error {
	return s.txInsertAt(ctx, sql.LevelSerializable, fn)
}

// txInsertAt is txInsert at the given isolation level (see txAt).
func (s *Store) txInsertAt(ctx context.Context, level sql.IsolationLevel, fn func(tx *gorm.DB) error) error {
	err := s.txAt(ctx, level, fn)
	for i := 1; i < txAttempts && s.kind == Postgres && isUnique(err); i++ { // (SQLite runs one transaction at a time)
		err = s.txAt(ctx, level, fn)
	}
	return err
}

// txAttempts is how often tx tries a transaction that keeps meeting serialization
// conflicts. The pauses between tries grow, about 2 s in all at worst.
const txAttempts = 20

// retryable reports a PostgreSQL serialization failure or deadlock, which a retry resolves.
func retryable(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01")
}

// isUnique reports a unique or primary key violation.
func isUnique(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "23505"
	}
	var se *sqlitedrv.Error
	if errors.As(err, &se) {
		return se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || se.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY
	}
	return errors.Is(err, gorm.ErrDuplicatedKey)
}

// notFound turns GORM's and database/sql's "no row" into ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// accountLocks queues callers per account within the process (see txAccount).
type accountLocks struct {
	mu sync.Mutex
	m  map[string]*accountLock
}

type accountLock struct {
	ch   chan struct{} // holds one token while the account is in use
	refs int           // callers holding or waiting
}

// acquire waits for the account's turn, or until ctx ends.
func (l *accountLocks) acquire(ctx context.Context, key string) (release func(), err error) {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*accountLock{}
	}
	a := l.m[key]
	if a == nil {
		a = &accountLock{ch: make(chan struct{}, 1)}
		l.m[key] = a
	}
	a.refs++
	l.mu.Unlock()
	done := func(held bool) {
		if held {
			<-a.ch
		}
		l.mu.Lock()
		if a.refs--; a.refs == 0 {
			delete(l.m, key)
		}
		l.mu.Unlock()
	}
	select {
	case a.ch <- struct{}{}:
		return func() { done(true) }, nil
	case <-ctx.Done():
		done(false)
		return nil, ctx.Err()
	}
}
