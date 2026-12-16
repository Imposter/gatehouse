-- Secrets (session IDs, codes, refresh tokens, interaction IDs) are stored as SHA-256 hashes.
CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    upstream        TEXT NOT NULL,
    upstream_sub    TEXT NOT NULL,
    email           TEXT NOT NULL DEFAULT '',
    email_verified  INTEGER NOT NULL DEFAULT 0,
    name            TEXT NOT NULL DEFAULT '',
    picture         TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    last_login_at   INTEGER NOT NULL,
    disabled        INTEGER NOT NULL DEFAULT 0,
    UNIQUE (upstream, upstream_sub)
);
CREATE INDEX users_email ON users (email);

CREATE TABLE sessions (
    id_hash       TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf          TEXT NOT NULL,
    upstream      TEXT NOT NULL,
    auth_time     INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    user_agent    TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    revoked_at    INTEGER
);
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE interactions (
    id_hash              TEXT PRIMARY KEY,
    kind                 TEXT NOT NULL,
    params               TEXT NOT NULL,
    browser_hash         TEXT NOT NULL,
    csrf                 TEXT NOT NULL,
    upstream_id          TEXT NOT NULL DEFAULT '',
    upstream_state_hash  TEXT NOT NULL DEFAULT '',
    upstream_nonce       TEXT NOT NULL DEFAULT '',
    upstream_verifier    TEXT NOT NULL DEFAULT '',
    user_id              TEXT NOT NULL DEFAULT '',
    session_hash         TEXT NOT NULL DEFAULT '',
    created_at           INTEGER NOT NULL,
    expires_at           INTEGER NOT NULL,
    completed_at         INTEGER
);
CREATE INDEX interactions_state ON interactions (upstream_state_hash);

CREATE TABLE auth_codes (
    code_hash       TEXT PRIMARY KEY,
    client_id       TEXT NOT NULL,
    user_id         TEXT NOT NULL,
    session_hash    TEXT NOT NULL,
    redirect_uri    TEXT NOT NULL,
    code_challenge  TEXT NOT NULL,
    scopes          TEXT NOT NULL,
    resource        TEXT NOT NULL,
    nonce           TEXT NOT NULL,
    auth_time       INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    used_at         INTEGER,
    grant_id        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE grants (
    id                   TEXT PRIMARY KEY,
    client_id            TEXT NOT NULL,
    user_id              TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    resource             TEXT NOT NULL,
    scopes               TEXT NOT NULL,
    auth_time            INTEGER NOT NULL,
    created_at           INTEGER NOT NULL,
    last_used_at         INTEGER NOT NULL,
    absolute_expires_at  INTEGER NOT NULL,
    revoked_at           INTEGER,
    revoked_reason       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX grants_user ON grants (user_id);
CREATE INDEX grants_client ON grants (client_id);

CREATE TABLE refresh_tokens (
    token_hash  TEXT PRIMARY KEY,
    grant_id    TEXT NOT NULL REFERENCES grants (id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER
);
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);

CREATE TABLE consents (
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id   TEXT NOT NULL,
    resource    TEXT NOT NULL,
    scopes      TEXT NOT NULL,
    granted_at  INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id, resource)
);

CREATE TABLE dcr_clients (
    client_id    TEXT PRIMARY KEY,
    secret_hash  TEXT NOT NULL DEFAULT '',
    metadata     TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);

CREATE TABLE cimd_cache (
    client_id   TEXT PRIMARY KEY,
    document    TEXT NOT NULL,
    fetched_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    event      TEXT NOT NULL,
    client_id  TEXT NOT NULL DEFAULT '',
    user_id    TEXT NOT NULL DEFAULT '',
    resource   TEXT NOT NULL DEFAULT '',
    grant_id   TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_ts ON audit (ts);
