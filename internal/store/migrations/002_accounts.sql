-- Local accounts, linked sign-ins, second factors and email links.
ALTER TABLE users ADD COLUMN profile_locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_codes ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE interactions ADD COLUMN pending_user_id TEXT NOT NULL DEFAULT '';
ALTER TABLE interactions ADD COLUMN pending_amr TEXT NOT NULL DEFAULT '';

-- Every way a user signs in with an upstream provider. users.upstream/upstream_sub stay as
-- the identity the account was created with ("local" for password sign-ups).
CREATE TABLE identities (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    upstream        TEXT NOT NULL,
    upstream_sub    TEXT NOT NULL,
    email           TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    last_login_at   INTEGER NOT NULL,
    UNIQUE (upstream, upstream_sub)
);
CREATE INDEX identities_user ON identities (user_id);
INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at)
    SELECT id, id, upstream, upstream_sub, email, created_at, last_login_at FROM users WHERE upstream <> 'local';

-- Argon2id hashes, and the lockout counter.
CREATE TABLE passwords (
    user_id       TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    hash          TEXT NOT NULL,
    changed_at    INTEGER NOT NULL,
    failed_count  INTEGER NOT NULL DEFAULT 0,
    locked_until  INTEGER NOT NULL DEFAULT 0
);

-- TOTP secrets are encrypted (AES-GCM, key in secret_key_file). last_step stops replays.
CREATE TABLE totp (
    user_id     TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret      BLOB NOT NULL,
    created_at  INTEGER NOT NULL,
    last_step   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE recovery_codes (
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    used_at     INTEGER,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE passkeys (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    credential    TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX passkeys_user ON passkeys (user_id);

-- One-time links sent by email or handed out by an admin (verify, reset, invite, email change).
CREATE TABLE email_tokens (
    token_hash  TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    email       TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER
);

-- Short-lived state for WebAuthn ceremonies and pending TOTP enrolment.
CREATE TABLE challenges (
    key         TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    data        BLOB NOT NULL,
    expires_at  INTEGER NOT NULL
);
