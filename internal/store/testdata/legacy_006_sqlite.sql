-- The schema Gatehouse's hand-written migrations (internal/migrate, removed) built at
-- version 006_wider_sources, on sqlite. Used to test upgrading such a database.
CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);
CREATE TABLE users (
    id TEXT PRIMARY KEY,
    upstream TEXT NOT NULL,
    upstream_sub TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    email_verified INTEGER NOT NULL DEFAULT 0,
    name TEXT NOT NULL DEFAULT '',
    picture TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_login_at INTEGER NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    UNIQUE (upstream, upstream_sub)
);
CREATE INDEX users_email ON users (email);
CREATE TABLE sessions (
    id_hash TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    csrf TEXT NOT NULL,
    upstream TEXT NOT NULL,
    auth_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    user_agent TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    revoked_at INTEGER
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE TABLE interactions (
    id_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    params TEXT NOT NULL,
    browser_hash TEXT NOT NULL,
    csrf TEXT NOT NULL,
    upstream_id TEXT NOT NULL DEFAULT '',
    upstream_state_hash TEXT NOT NULL DEFAULT '',
    upstream_nonce TEXT NOT NULL DEFAULT '',
    upstream_verifier TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    session_hash TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    completed_at INTEGER
);
CREATE INDEX interactions_state ON interactions (upstream_state_hash);
CREATE TABLE auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    session_hash TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scopes TEXT NOT NULL,
    resource TEXT NOT NULL,
    nonce TEXT NOT NULL,
    auth_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    grant_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE grants (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    resource TEXT NOT NULL,
    scopes TEXT NOT NULL,
    auth_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    absolute_expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    revoked_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX grants_user ON grants (user_id);
CREATE INDEX grants_client ON grants (client_id);
CREATE TABLE refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    grant_id TEXT REFERENCES grants (id) ON DELETE CASCADE NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);
CREATE TABLE consents (
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    scopes TEXT NOT NULL,
    granted_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id, resource)
);
CREATE TABLE dcr_clients (
    client_id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE cimd_cache (
    client_id TEXT PRIMARY KEY,
    document TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    event TEXT NOT NULL,
    client_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL DEFAULT '',
    grant_id TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_ts ON audit (ts);
INSERT INTO schema_migrations (version, applied_at) VALUES ('001_init', 1700000000);
ALTER TABLE users ADD COLUMN profile_locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_codes ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE interactions ADD COLUMN pending_user_id TEXT NOT NULL DEFAULT '';
ALTER TABLE interactions ADD COLUMN pending_amr TEXT NOT NULL DEFAULT '';
CREATE TABLE identities (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    upstream TEXT NOT NULL,
    upstream_sub TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_login_at INTEGER NOT NULL,
    UNIQUE (upstream, upstream_sub)
);
CREATE INDEX identities_user ON identities (user_id);
INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at)
    SELECT id, id, upstream, upstream_sub, email, created_at, last_login_at FROM users WHERE upstream <> 'local';
CREATE TABLE passwords (
    user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    changed_at INTEGER NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE totp (
    user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    last_step INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE recovery_codes (
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    code_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    used_at INTEGER,
    PRIMARY KEY (user_id, code_hash)
);
CREATE TABLE passkeys (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    name TEXT NOT NULL,
    credential TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX passkeys_user ON passkeys (user_id);
CREATE TABLE email_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    kind TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE TABLE challenges (
    key TEXT PRIMARY KEY,
    user_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    data BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
INSERT INTO schema_migrations (version, applied_at) VALUES ('002_accounts', 1700000000);
CREATE TABLE login_throttle (
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    source TEXT NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, source)
);
ALTER TABLE dcr_clients ADD COLUMN used_at INTEGER;
INSERT INTO schema_migrations (version, applied_at) VALUES ('003_security', 1700000000);
CREATE TABLE login_sources (
    user_id TEXT REFERENCES users (id) ON DELETE CASCADE NOT NULL,
    source TEXT NOT NULL,
    last_ok_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, source)
);
INSERT INTO schema_migrations (version, applied_at) VALUES ('004_known_sources', 1700000000);
ALTER TABLE dcr_clients ADD COLUMN source TEXT NOT NULL DEFAULT '';
INSERT INTO schema_migrations (version, applied_at) VALUES ('005_dcr_source', 1700000000);
ALTER TABLE dcr_clients ADD COLUMN source_wide TEXT NOT NULL DEFAULT '';
ALTER TABLE login_throttle ADD COLUMN alerted INTEGER NOT NULL DEFAULT 0;
INSERT INTO schema_migrations (version, applied_at) VALUES ('006_wider_sources', 1700000000);
