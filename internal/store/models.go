package store

import "encoding/json"

// The schema, as GORM models. A fresh database is created from these (see schema.go), and
// every later change is a migration in schema.go. Table and column names match the schema
// earlier versions built, so an existing database is used as it is.
//
// Every row belongs to one realm (a tenant: its own issuer, users and clients). Tables whose
// rows are looked up by anything but a user ID carry a realm column, and the store filters
// on it (Store.Realm); rows that belong to a user (passwords, factors, consents, counters)
// share their user's realm. Rows from before realms existed are in realm "default".
//
// Times are Unix seconds. Every bearer secret (session ID, interaction ID, authorization
// code, refresh token, email link) is stored only as its SHA-256 hash. Rows that belong to a
// user reference users (id) and are deleted with the user.

// OwnedByUser is embedded in rows that belong to a user, for the cascading reference. It
// must be exported: GORM ignores embedded structs whose type name isn't. The store also
// deletes these rows itself (deleteUserRows), so a database without the reference is still
// cleaned up.
type OwnedByUser struct {
	Owner *User `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE" json:"-"`
}

type User struct {
	ID            string `gorm:"column:id;primaryKey;index:users_realm_created,priority:3" json:"id"`
	Realm         string `gorm:"column:realm;not null;uniqueIndex:users_realm_upstream_sub,priority:1;index:users_realm_created,priority:1" json:"realm"`
	Upstream      string `gorm:"column:upstream;not null;uniqueIndex:users_realm_upstream_sub,priority:2" json:"upstream"`
	UpstreamSub   string `gorm:"column:upstream_sub;not null;uniqueIndex:users_realm_upstream_sub,priority:3" json:"upstream_sub"`
	Email         string `gorm:"column:email;not null;default:'';index:users_email" json:"email"`
	EmailVerified bool   `gorm:"column:email_verified;not null;default:false" json:"email_verified"`
	Name          string `gorm:"column:name;not null;default:''" json:"name"`
	Picture       string `gorm:"column:picture;not null;default:''" json:"picture,omitempty"`
	CreatedAt     int64  `gorm:"column:created_at;not null;autoCreateTime:false;index:users_realm_created,priority:2" json:"created_at"`
	LastLoginAt   int64  `gorm:"column:last_login_at;not null" json:"last_login_at"`
	Disabled      bool   `gorm:"column:disabled;not null;default:false" json:"disabled"`
	// ProfileLocked: the user edited their profile, so upstream sign-ins don't overwrite it.
	ProfileLocked bool `gorm:"column:profile_locked;not null;default:false" json:"-"`
	// Locale is the user's chosen language for pages and email (a BCP 47 tag), or "".
	Locale string `gorm:"column:locale;not null;default:''" json:"locale,omitempty"`
	// Phone is an E.164 number ("+14155550100") or "". Only a verified one receives
	// sign-in codes.
	Phone         string `gorm:"column:phone;not null;default:''" json:"phone,omitempty"`
	PhoneVerified bool   `gorm:"column:phone_verified;not null;default:false" json:"phone_verified,omitempty"`
	// RequiredActions are what an admin asked the user to do at their next sign-in
	// (config.RequiredActions); each is dropped once done.
	RequiredActions ActionList `gorm:"column:required_actions;not null;default:''" json:"required_actions,omitempty"`
	// TermsVersion is the version of the terms the user last accepted, at TermsAcceptedAt.
	TermsVersion    string `gorm:"column:terms_version;not null;default:''" json:"terms_version,omitempty"`
	TermsAcceptedAt int64  `gorm:"column:terms_accepted_at;not null;default:0" json:"terms_accepted_at,omitempty"`
}

func (User) TableName() string { return "users" }

type Session struct {
	IDHash     string `gorm:"column:id_hash;primaryKey" json:"id"`
	Realm      string `gorm:"column:realm;not null" json:"-"`
	UserID     string `gorm:"column:user_id;not null;index:sessions_user" json:"-"`
	CSRF       string `gorm:"column:csrf;not null" json:"-"`
	Upstream   string `gorm:"column:upstream;not null" json:"upstream"`
	AuthTime   int64  `gorm:"column:auth_time;not null" json:"auth_time"`
	CreatedAt  int64  `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
	LastSeenAt int64  `gorm:"column:last_seen_at;not null" json:"last_seen_at"`
	ExpiresAt  int64  `gorm:"column:expires_at;not null" json:"expires_at"`
	UserAgent  string `gorm:"column:user_agent;not null;default:''" json:"user_agent"`
	IP         string `gorm:"column:ip;not null;default:''" json:"ip"`
	RevokedAt  *int64 `gorm:"column:revoked_at" json:"-"`
	AMR        string `gorm:"column:amr;not null;default:''" json:"amr"` // space-separated RFC 8176 methods: pwd otp hwk fed ...
	// ImpersonatorID is the console user who signed in as the user (impersonation), or "".
	ImpersonatorID string `gorm:"column:impersonator_id;not null;default:''" json:"impersonator_id,omitempty"`
	OwnedByUser
}

func (Session) TableName() string { return "sessions" }

type Interaction struct {
	IDHash            string     `gorm:"column:id_hash;primaryKey"`
	Realm             string     `gorm:"column:realm;not null" json:"-"`
	Kind              string     `gorm:"column:kind;not null"` // "authorize" or "account"
	Params            AuthParams `gorm:"column:params;not null;serializer:json;type:text"`
	BrowserHash       string     `gorm:"column:browser_hash;not null"`
	CSRF              string     `gorm:"column:csrf;not null"`
	UpstreamID        string     `gorm:"column:upstream_id;not null;default:''"`
	UpstreamStateHash string     `gorm:"column:upstream_state_hash;not null;default:'';index:interactions_state"`
	UpstreamNonce     string     `gorm:"column:upstream_nonce;not null;default:''"`
	UpstreamVerifier  string     `gorm:"column:upstream_verifier;not null;default:''"`
	UserID            string     `gorm:"column:user_id;not null;default:''"`
	SessionHash       string     `gorm:"column:session_hash;not null;default:''"`
	PendingUserID     string     `gorm:"column:pending_user_id;not null;default:''"` // password accepted, second factor still to come
	PendingAMR        string     `gorm:"column:pending_amr;not null;default:''"`
	CreatedAt         int64      `gorm:"column:created_at;not null;autoCreateTime:false"`
	ExpiresAt         int64      `gorm:"column:expires_at;not null"`
	CompletedAt       *int64     `gorm:"column:completed_at"`
}

func (Interaction) TableName() string { return "interactions" }

type AuthCode struct {
	CodeHash      string   `gorm:"column:code_hash;primaryKey"`
	Realm         string   `gorm:"column:realm;not null" json:"-"`
	ClientID      string   `gorm:"column:client_id;not null"`
	UserID        string   `gorm:"column:user_id;not null"`
	SessionHash   string   `gorm:"column:session_hash;not null"`
	RedirectURI   string   `gorm:"column:redirect_uri;not null"`
	CodeChallenge string   `gorm:"column:code_challenge;not null"`
	Scopes        []string `gorm:"column:scopes;not null;serializer:json;type:text"`
	Resource      string   `gorm:"column:resource;not null"`
	Nonce         string   `gorm:"column:nonce;not null"`
	AuthTime      int64    `gorm:"column:auth_time;not null"`
	AMR           string   `gorm:"column:amr;not null;default:''"`
	CreatedAt     int64    `gorm:"column:created_at;not null;autoCreateTime:false"`
	ExpiresAt     int64    `gorm:"column:expires_at;not null"`
	UsedAt        *int64   `gorm:"column:used_at"`
	GrantID       string   `gorm:"column:grant_id;not null;default:''"`
	// DPoPJKT binds the code to a DPoP key (RFC 9449 §10, the dpop_jkt parameter): only a
	// token request with a proof from that key redeems it.
	DPoPJKT string `gorm:"column:dpop_jkt;not null;default:''"`
	// OrgID is the organization the sign-in is for, or "".
	OrgID string `gorm:"column:org_id;not null;default:''"`
	// Attested: the app that signed the user in proved what it is (app attestation), and
	// must go on proving it to redeem the code and to refresh the grant's tokens.
	Attested bool `gorm:"column:attested;not null;default:false"`
}

func (AuthCode) TableName() string { return "auth_codes" }

// Grant is one user's authorization of one client (for one resource): a refresh-token family.
type Grant struct {
	ID                string   `gorm:"column:id;primaryKey" json:"id"`
	Realm             string   `gorm:"column:realm;not null" json:"-"`
	ClientID          string   `gorm:"column:client_id;not null;index:grants_client" json:"client_id"`
	UserID            string   `gorm:"column:user_id;not null;index:grants_user" json:"user_id"`
	Resource          string   `gorm:"column:resource;not null" json:"resource"`
	Scopes            []string `gorm:"column:scopes;not null;serializer:json;type:text" json:"scopes"`
	AuthTime          int64    `gorm:"column:auth_time;not null" json:"auth_time"`
	CreatedAt         int64    `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
	LastUsedAt        int64    `gorm:"column:last_used_at;not null" json:"last_used_at"`
	AbsoluteExpiresAt int64    `gorm:"column:absolute_expires_at;not null" json:"expires_at"`
	RevokedAt         *int64   `gorm:"column:revoked_at" json:"revoked_at,omitempty"`
	RevokedReason     string   `gorm:"column:revoked_reason;not null;default:''" json:"revoked_reason,omitempty"`
	// DPoPJKT binds a public client's refresh tokens to its DPoP key (RFC 9449 §5).
	DPoPJKT string `gorm:"column:dpop_jkt;not null;default:''" json:"-"`
	// OrgID is the organization the grant is for, or "": its tokens name it while the user
	// is a member.
	OrgID string `gorm:"column:org_id;not null;default:''" json:"org_id,omitempty"`
	// AMR is how the user signed in for the grant (the session's amr), which its tokens'
	// acr is worked out from, refreshed ones too.
	AMR string `gorm:"column:amr;not null;default:''" json:"amr,omitempty"`
	// Attested: see AuthCode.
	Attested bool `gorm:"column:attested;not null;default:false" json:"attested,omitempty"`
	OwnedByUser
}

func (Grant) TableName() string { return "grants" }

type refreshToken struct {
	TokenHash string `gorm:"column:token_hash;primaryKey"`
	GrantID   string `gorm:"column:grant_id;not null;index:refresh_tokens_grant"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	ExpiresAt int64  `gorm:"column:expires_at;not null"`
	UsedAt    *int64 `gorm:"column:used_at"`
	Grant     *Grant `gorm:"foreignKey:GrantID;references:ID;constraint:OnDelete:CASCADE"`
}

func (refreshToken) TableName() string { return "refresh_tokens" }

type consent struct {
	UserID    string   `gorm:"column:user_id;primaryKey"`
	ClientID  string   `gorm:"column:client_id;primaryKey"`
	Resource  string   `gorm:"column:resource;primaryKey"`
	Scopes    []string `gorm:"column:scopes;not null;serializer:json;type:text"`
	GrantedAt int64    `gorm:"column:granted_at;not null"`
	OwnedByUser
}

func (consent) TableName() string { return "consents" }

type DCRClient struct {
	ClientID   string          `gorm:"column:client_id;primaryKey"`
	Realm      string          `gorm:"column:realm;not null" json:"-"`
	SecretHash string          `gorm:"column:secret_hash;not null;default:''"`
	Metadata   json.RawMessage `gorm:"column:metadata;not null;serializer:json;type:text"`
	CreatedAt  int64           `gorm:"column:created_at;not null;autoCreateTime:false"`
	UsedAt     *int64          `gorm:"column:used_at"`
	// The network that registered the client, and its wider allocation (see CreateDCRClientCapped).
	Source     string `gorm:"column:source;not null;default:''"`
	SourceWide string `gorm:"column:source_wide;not null;default:''"`
}

func (DCRClient) TableName() string { return "dcr_clients" }

type cimdCache struct {
	ClientID  string `gorm:"column:client_id;primaryKey"`
	Document  string `gorm:"column:document;not null"`
	FetchedAt int64  `gorm:"column:fetched_at;not null"`
	ExpiresAt int64  `gorm:"column:expires_at;not null"`
}

func (cimdCache) TableName() string { return "cimd_cache" }

type auditRow struct {
	ID       int64  `gorm:"column:id;primaryKey;autoIncrement"`
	Realm    string `gorm:"column:realm;not null;index:audit_realm_event,priority:1;index:audit_realm_user,priority:1;index:audit_realm_client,priority:1" json:"-"`
	TS       int64  `gorm:"column:ts;not null;index:audit_ts;index:audit_realm_event,priority:3"`
	Event    string `gorm:"column:event;not null;index:audit_realm_event,priority:2"`
	ClientID string `gorm:"column:client_id;not null;default:'';index:audit_realm_client,priority:2"`
	UserID   string `gorm:"column:user_id;not null;default:'';index:audit_realm_user,priority:2"`
	Resource string `gorm:"column:resource;not null;default:''"`
	GrantID  string `gorm:"column:grant_id;not null;default:''"`
	IP       string `gorm:"column:ip;not null;default:''"`
	Detail   string `gorm:"column:detail;not null;default:''"` // JSON, or empty
}

func (auditRow) TableName() string { return "audit" }

// Identity is one upstream provider sign-in linked to a user. users.upstream/upstream_sub
// stay as the identity the account was created with ("local" for password sign-ups).
type Identity struct {
	ID          string `gorm:"column:id;primaryKey" json:"id"`
	Realm       string `gorm:"column:realm;not null;uniqueIndex:identities_realm_upstream_sub,priority:1" json:"-"`
	UserID      string `gorm:"column:user_id;not null;index:identities_user" json:"-"`
	Upstream    string `gorm:"column:upstream;not null;uniqueIndex:identities_realm_upstream_sub,priority:2" json:"upstream"`
	UpstreamSub string `gorm:"column:upstream_sub;not null;uniqueIndex:identities_realm_upstream_sub,priority:3" json:"-"`
	Email       string `gorm:"column:email;not null;default:''" json:"email,omitempty"`
	CreatedAt   int64  `gorm:"column:created_at;not null;autoCreateTime:false" json:"created_at"`
	LastLoginAt int64  `gorm:"column:last_login_at;not null" json:"last_login_at"`
	// Claims are the provider's claims claim mappers use, from the latest sign-in (a JSON
	// object, or "").
	Claims string `gorm:"column:claims;not null;default:''" json:"-"`
	// Token is the provider's refresh token from the latest sign-in, sealed by the server,
	// for a provider that has to be told when the account goes (see UpstreamRevocation).
	Token []byte `gorm:"column:token" json:"-"`
	OwnedByUser
}

func (Identity) TableName() string { return "identities" }

// password holds an Argon2id hash. (failed_count and locked_until are left from an earlier
// lockout scheme and unused; login_throttle replaced them.)
type password struct {
	UserID      string `gorm:"column:user_id;primaryKey"`
	Hash        string `gorm:"column:hash;not null"`
	ChangedAt   int64  `gorm:"column:changed_at;not null"`
	FailedCount int64  `gorm:"column:failed_count;not null;default:0"`
	LockedUntil int64  `gorm:"column:locked_until;not null;default:0"`
	OwnedByUser
}

func (password) TableName() string { return "passwords" }

// totp secrets are encrypted (AES-GCM, key in secret_key_file). last_step stops replays.
type totp struct {
	UserID    string `gorm:"column:user_id;primaryKey"`
	Secret    []byte `gorm:"column:secret;not null"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	LastStep  int64  `gorm:"column:last_step;not null;default:0"`
	OwnedByUser
}

func (totp) TableName() string { return "totp" }

type recoveryCode struct {
	UserID    string `gorm:"column:user_id;primaryKey"`
	CodeHash  string `gorm:"column:code_hash;primaryKey"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	UsedAt    *int64 `gorm:"column:used_at"`
	OwnedByUser
}

func (recoveryCode) TableName() string { return "recovery_codes" }

type passkeyRow struct {
	ID         string `gorm:"column:id;primaryKey"`
	UserID     string `gorm:"column:user_id;not null;index:passkeys_user"`
	Name       string `gorm:"column:name;not null"`
	Credential string `gorm:"column:credential;not null"` // the go-webauthn Credential, as JSON
	CreatedAt  int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	LastUsedAt int64  `gorm:"column:last_used_at;not null;default:0"`
	OwnedByUser
}

func (passkeyRow) TableName() string { return "passkeys" }

// emailToken is a one-time link sent by email or handed out by an admin.
type emailToken struct {
	TokenHash string `gorm:"column:token_hash;primaryKey"`
	Realm     string `gorm:"column:realm;not null" json:"-"`
	UserID    string `gorm:"column:user_id;not null;index:email_tokens_user,priority:1"`
	Kind      string `gorm:"column:kind;not null;index:email_tokens_user,priority:2"`
	Email     string `gorm:"column:email;not null;default:''"`
	CreatedAt int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
	ExpiresAt int64  `gorm:"column:expires_at;not null"`
	UsedAt    *int64 `gorm:"column:used_at"`
	OwnedByUser
}

func (emailToken) TableName() string { return "email_tokens" }

// challenge is short-lived state for WebAuthn ceremonies, pending TOTP enrolment and
// email-link confirmations.
type challenge struct {
	Key       string `gorm:"column:key;primaryKey"`
	Realm     string `gorm:"column:realm;not null" json:"-"`
	UserID    string `gorm:"column:user_id;not null;default:''"`
	Kind      string `gorm:"column:kind;not null"`
	Data      []byte `gorm:"column:data;not null"`
	ExpiresAt int64  `gorm:"column:expires_at;not null"`
}

func (challenge) TableName() string { return "challenges" }

// loginThrottle counts password and second-factor guesses, before they are checked. source
// is the client network (an IPv4 address or IPv6 /64) with a kind prefix, "*" for the
// account-wide ceiling, or "day" for the day window (whose locked_until is the window's end).
type loginThrottle struct {
	UserID      string `gorm:"column:user_id;primaryKey"`
	Source      string `gorm:"column:source;primaryKey"`
	FailedCount int    `gorm:"column:failed_count;not null;default:0"`
	LockedUntil int64  `gorm:"column:locked_until;not null;default:0"`
	UpdatedAt   int64  `gorm:"column:updated_at;not null;autoUpdateTime:false"`
	Alerted     bool   `gorm:"column:alerted;not null;default:false"`
	OwnedByUser
}

func (loginThrottle) TableName() string { return "login_throttle" }

// loginSource is a network a user has completed a sign-in from.
type loginSource struct {
	UserID   string `gorm:"column:user_id;primaryKey"`
	Source   string `gorm:"column:source;primaryKey"`
	LastOKAt int64  `gorm:"column:last_ok_at;not null"`
	OwnedByUser
}

func (loginSource) TableName() string { return "login_sources" }

// usedJTI remembers a JWT ID until the JWT expires: client assertions (so each is used
// once) and revoked access tokens that have no grant (client credentials). key_hash is the
// hash of the realm, kind, client and jti.
type usedJTI struct {
	KeyHash   string `gorm:"column:key_hash;primaryKey"`
	Realm     string `gorm:"column:realm;not null"`
	Kind      string `gorm:"column:kind;not null"`
	ExpiresAt int64  `gorm:"column:expires_at;not null;index:jtis_expires"`
}

func (usedJTI) TableName() string { return "jtis" }

// mailOutbox is an account email waiting to be sent (see outbox.go). Body is sealed with
// secret_key_file and bound to the recipient. claimed_until and claim are a worker's lease.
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

func (mailOutbox) TableName() string { return "mail_outbox" }

// DeviceCode is a device authorization (RFC 8628): a device waits, polling with the device
// code, while the user enters the user code in a browser and approves. Both codes are
// stored only as hashes (the user code's includes the realm, so it is unique per realm).
// user_id and the sign-in fields are set when the user decides.
type DeviceCode struct {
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
	Status       string   `gorm:"column:status;not null"` // pending, approved or denied
	UserID       string   `gorm:"column:user_id;not null;default:'';index:device_codes_user"`
	SessionHash  string   `gorm:"column:session_hash;not null;default:''"`
	AuthTime     int64    `gorm:"column:auth_time;not null;default:0"`
	AMR          string   `gorm:"column:amr;not null;default:''"`
	UsedAt       *int64   `gorm:"column:used_at"`
	GrantID      string   `gorm:"column:grant_id;not null;default:''"`
}

func (DeviceCode) TableName() string { return "device_codes" }

// rpSession is a client (a relying party) that a session handed an ID token to, kept so the
// client hears when the session ends (OpenID Connect Back-Channel Logout). Only clients
// that take back-channel logout are recorded. sid is the ID tokens' sid claim: the
// session's when it was recorded (a sign-in again in the same browser moves the row to the
// new session, keeping the sid the client knows).
type rpSession struct {
	SessionHash string `gorm:"column:session_hash;primaryKey"`
	ClientID    string `gorm:"column:client_id;primaryKey"`
	Realm       string `gorm:"column:realm;not null"`
	UserID      string `gorm:"column:user_id;not null;index:rp_sessions_user"`
	SID         string `gorm:"column:sid;primaryKey"`
	CreatedAt   int64  `gorm:"column:created_at;not null;autoCreateTime:false"`
}

func (rpSession) TableName() string { return "rp_sessions" }

// outboxRow is a notification to a client waiting to be delivered (backchannel_outbox): a
// back-channel logout token, or a CIBA ping. It holds no bearer secret in the clear (a
// ping's body is sealed by the server) and no reference to the user, so a logout for a
// deleted user still goes out.
type outboxRow struct {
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

func (outboxRow) TableName() string { return "backchannel_outbox" }

// webhookDelivery is an event queued for, or delivered to, a webhook (see webhooks.go).
// msg_id is the stable message ID receivers deduplicate by. claimed_until and claim are a
// worker's lease.
type webhookDelivery struct {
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

func (webhookDelivery) TableName() string { return "webhook_deliveries" }

// CIBARequest is a client-initiated backchannel authentication request (OpenID Connect
// CIBA): a client asks for a user's sign-in, the user approves it on their account page, and
// the client polls the token endpoint (or is pinged, then asks). auth_req_id is stored only
// as its hash. A request whose hint named nobody Gatehouse may sign in has no user_id: it
// is never shown to anyone and expires (see handleBackchannelAuthorize).
type CIBARequest struct {
	IDHash         string   `gorm:"column:id_hash;primaryKey"`
	Realm          string   `gorm:"column:realm;not null"`
	ClientID       string   `gorm:"column:client_id;not null"`
	UserID         string   `gorm:"column:user_id;not null;default:'';index:ciba_requests_user"`
	Scopes         []string `gorm:"column:scopes;not null;serializer:json;type:text"`
	Resource       string   `gorm:"column:resource;not null;default:''"`
	BindingMessage string   `gorm:"column:binding_message;not null;default:''"`
	Mode           string   `gorm:"column:mode;not null"` // poll or ping
	Notify         []byte   `gorm:"column:notify"`        // ping: sealed by the server
	Interval       int64    `gorm:"column:interval_seconds;not null"`
	LastPolledAt   int64    `gorm:"column:last_polled_at;not null;default:0"`
	CreatedAt      int64    `gorm:"column:created_at;not null;autoCreateTime:false"`
	ExpiresAt      int64    `gorm:"column:expires_at;not null;index:ciba_requests_expires"`
	Status         string   `gorm:"column:status;not null"` // pending, approved or denied
	SessionHash    string   `gorm:"column:session_hash;not null;default:''"`
	AuthTime       int64    `gorm:"column:auth_time;not null;default:0"`
	AMR            string   `gorm:"column:amr;not null;default:''"`
	UsedAt         *int64   `gorm:"column:used_at"`
	GrantID        string   `gorm:"column:grant_id;not null;default:''"`
}

func (CIBARequest) TableName() string { return "ciba_requests" }

// userTables are the tables whose rows belong to a user (user_id references users (id)).
var userTables = []string{"sessions", "grants", "consents", "identities", "passwords", "totp",
	"recovery_codes", "passkeys", "email_tokens", "login_throttle", "login_sources",
	"group_members", "user_roles", "user_attributes", "org_members", "directory_disabled", "scim_users"}

// models is every table, in an order that creates referenced tables first.
var models = []any{
	&User{}, &Session{}, &Interaction{}, &AuthCode{}, &Grant{}, &refreshToken{}, &consent{},
	&DCRClient{}, &cimdCache{}, &auditRow{}, &Identity{}, &password{}, &totp{}, &recoveryCode{},
	&passkeyRow{}, &emailToken{}, &challenge{}, &loginThrottle{}, &loginSource{},
	&usedJTI{}, &mailOutbox{}, &DeviceCode{}, &rpSession{}, &outboxRow{}, &CIBARequest{},
	&Group{}, &groupMember{}, &RoleAssignment{}, &UserAttribute{},
	&Organization{}, &OrgMember{}, &OrgInvite{}, &LoginCode{}, &webhookDelivery{}, &ConfigEntity{}, &configVersion{},
	&directoryJob{}, &directoryDisabled{}, &SCIMUser{}, &SCIMGroup{}, &Instance{}, &UpstreamRevocation{}, &AppInstance{},
}
