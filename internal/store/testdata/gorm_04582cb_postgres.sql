-- The schema Gatehouse 04582cb (the first GORM version) created on a fresh postgres database:
-- no foreign keys to users. Used to test the 007_user_references migration that repairs it.
CREATE TABLE audit (
    id bigint NOT NULL,
    ts bigint NOT NULL,
    event text NOT NULL,
    client_id text DEFAULT ''::text NOT NULL,
    user_id text DEFAULT ''::text NOT NULL,
    resource text DEFAULT ''::text NOT NULL,
    grant_id text DEFAULT ''::text NOT NULL,
    ip text DEFAULT ''::text NOT NULL,
    detail text DEFAULT ''::text NOT NULL
);
CREATE SEQUENCE audit_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE audit_id_seq OWNED BY audit.id;
CREATE TABLE auth_codes (
    code_hash text NOT NULL,
    client_id text NOT NULL,
    user_id text NOT NULL,
    session_hash text NOT NULL,
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    scopes text NOT NULL,
    resource text NOT NULL,
    nonce text NOT NULL,
    auth_time bigint NOT NULL,
    amr text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    used_at bigint,
    grant_id text DEFAULT ''::text NOT NULL
);
CREATE TABLE challenges (
    key text NOT NULL,
    user_id text DEFAULT ''::text NOT NULL,
    kind text NOT NULL,
    data bytea NOT NULL,
    expires_at bigint NOT NULL
);
CREATE TABLE cimd_cache (
    client_id text NOT NULL,
    document text NOT NULL,
    fetched_at bigint NOT NULL,
    expires_at bigint NOT NULL
);
CREATE TABLE consents (
    user_id text NOT NULL,
    client_id text NOT NULL,
    resource text NOT NULL,
    scopes text NOT NULL,
    granted_at bigint NOT NULL
);
CREATE TABLE dcr_clients (
    client_id text NOT NULL,
    secret_hash text DEFAULT ''::text NOT NULL,
    metadata text NOT NULL,
    created_at bigint NOT NULL,
    used_at bigint,
    source text DEFAULT ''::text NOT NULL,
    source_wide text DEFAULT ''::text NOT NULL
);
CREATE TABLE email_tokens (
    token_hash text NOT NULL,
    user_id text NOT NULL,
    kind text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    used_at bigint
);
CREATE TABLE gatehouse_migrations (
    id character varying(255) NOT NULL
);
CREATE TABLE grants (
    id text NOT NULL,
    client_id text NOT NULL,
    user_id text NOT NULL,
    resource text NOT NULL,
    scopes text NOT NULL,
    auth_time bigint NOT NULL,
    created_at bigint NOT NULL,
    last_used_at bigint NOT NULL,
    absolute_expires_at bigint NOT NULL,
    revoked_at bigint,
    revoked_reason text DEFAULT ''::text NOT NULL
);
CREATE TABLE identities (
    id text NOT NULL,
    user_id text NOT NULL,
    upstream text NOT NULL,
    upstream_sub text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    last_login_at bigint NOT NULL
);
CREATE TABLE interactions (
    id_hash text NOT NULL,
    kind text NOT NULL,
    params text NOT NULL,
    browser_hash text NOT NULL,
    csrf text NOT NULL,
    upstream_id text DEFAULT ''::text NOT NULL,
    upstream_state_hash text DEFAULT ''::text NOT NULL,
    upstream_nonce text DEFAULT ''::text NOT NULL,
    upstream_verifier text DEFAULT ''::text NOT NULL,
    user_id text DEFAULT ''::text NOT NULL,
    session_hash text DEFAULT ''::text NOT NULL,
    pending_user_id text DEFAULT ''::text NOT NULL,
    pending_amr text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    completed_at bigint
);
CREATE TABLE login_sources (
    user_id text NOT NULL,
    source text NOT NULL,
    last_ok_at bigint NOT NULL
);
CREATE TABLE login_throttle (
    user_id text NOT NULL,
    source text NOT NULL,
    failed_count bigint DEFAULT 0 NOT NULL,
    locked_until bigint DEFAULT 0 NOT NULL,
    updated_at bigint NOT NULL,
    alerted boolean DEFAULT false NOT NULL
);
CREATE TABLE passkeys (
    id text NOT NULL,
    user_id text NOT NULL,
    name text NOT NULL,
    credential text NOT NULL,
    created_at bigint NOT NULL,
    last_used_at bigint DEFAULT 0 NOT NULL
);
CREATE TABLE passwords (
    user_id text NOT NULL,
    hash text NOT NULL,
    changed_at bigint NOT NULL,
    failed_count bigint DEFAULT 0 NOT NULL,
    locked_until bigint DEFAULT 0 NOT NULL
);
CREATE TABLE recovery_codes (
    user_id text NOT NULL,
    code_hash text NOT NULL,
    created_at bigint NOT NULL,
    used_at bigint
);
CREATE TABLE refresh_tokens (
    token_hash text NOT NULL,
    grant_id text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    used_at bigint
);
CREATE TABLE sessions (
    id_hash text NOT NULL,
    user_id text NOT NULL,
    csrf text NOT NULL,
    upstream text NOT NULL,
    auth_time bigint NOT NULL,
    created_at bigint NOT NULL,
    last_seen_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    user_agent text DEFAULT ''::text NOT NULL,
    ip text DEFAULT ''::text NOT NULL,
    revoked_at bigint,
    amr text DEFAULT ''::text NOT NULL
);
CREATE TABLE totp (
    user_id text NOT NULL,
    secret bytea NOT NULL,
    created_at bigint NOT NULL,
    last_step bigint DEFAULT 0 NOT NULL
);
CREATE TABLE users (
    id text NOT NULL,
    upstream text NOT NULL,
    upstream_sub text NOT NULL,
    email text DEFAULT ''::text NOT NULL,
    email_verified boolean DEFAULT false NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    picture text DEFAULT ''::text NOT NULL,
    created_at bigint NOT NULL,
    last_login_at bigint NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    profile_locked boolean DEFAULT false NOT NULL
);
ALTER TABLE ONLY audit ALTER COLUMN id SET DEFAULT nextval('audit_id_seq'::regclass);
ALTER TABLE ONLY audit
    ADD CONSTRAINT audit_pkey PRIMARY KEY (id);
ALTER TABLE ONLY auth_codes
    ADD CONSTRAINT auth_codes_pkey PRIMARY KEY (code_hash);
ALTER TABLE ONLY challenges
    ADD CONSTRAINT challenges_pkey PRIMARY KEY (key);
ALTER TABLE ONLY cimd_cache
    ADD CONSTRAINT cimd_cache_pkey PRIMARY KEY (client_id);
ALTER TABLE ONLY consents
    ADD CONSTRAINT consents_pkey PRIMARY KEY (user_id, client_id, resource);
ALTER TABLE ONLY dcr_clients
    ADD CONSTRAINT dcr_clients_pkey PRIMARY KEY (client_id);
ALTER TABLE ONLY email_tokens
    ADD CONSTRAINT email_tokens_pkey PRIMARY KEY (token_hash);
ALTER TABLE ONLY gatehouse_migrations
    ADD CONSTRAINT gatehouse_migrations_pkey PRIMARY KEY (id);
ALTER TABLE ONLY grants
    ADD CONSTRAINT grants_pkey PRIMARY KEY (id);
ALTER TABLE ONLY identities
    ADD CONSTRAINT identities_pkey PRIMARY KEY (id);
ALTER TABLE ONLY interactions
    ADD CONSTRAINT interactions_pkey PRIMARY KEY (id_hash);
ALTER TABLE ONLY login_sources
    ADD CONSTRAINT login_sources_pkey PRIMARY KEY (user_id, source);
ALTER TABLE ONLY login_throttle
    ADD CONSTRAINT login_throttle_pkey PRIMARY KEY (user_id, source);
ALTER TABLE ONLY passkeys
    ADD CONSTRAINT passkeys_pkey PRIMARY KEY (id);
ALTER TABLE ONLY passwords
    ADD CONSTRAINT passwords_pkey PRIMARY KEY (user_id);
ALTER TABLE ONLY recovery_codes
    ADD CONSTRAINT recovery_codes_pkey PRIMARY KEY (user_id, code_hash);
ALTER TABLE ONLY refresh_tokens
    ADD CONSTRAINT refresh_tokens_pkey PRIMARY KEY (token_hash);
ALTER TABLE ONLY sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (id_hash);
ALTER TABLE ONLY totp
    ADD CONSTRAINT totp_pkey PRIMARY KEY (user_id);
ALTER TABLE ONLY users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);
CREATE INDEX audit_ts ON audit USING btree (ts);
CREATE INDEX grants_client ON grants USING btree (client_id);
CREATE INDEX grants_user ON grants USING btree (user_id);
CREATE UNIQUE INDEX identities_upstream_upstream_sub ON identities USING btree (upstream, upstream_sub);
CREATE INDEX identities_user ON identities USING btree (user_id);
CREATE INDEX interactions_state ON interactions USING btree (upstream_state_hash);
CREATE INDEX passkeys_user ON passkeys USING btree (user_id);
CREATE INDEX refresh_tokens_grant ON refresh_tokens USING btree (grant_id);
CREATE INDEX sessions_user ON sessions USING btree (user_id);
CREATE INDEX users_email ON users USING btree (email);
CREATE UNIQUE INDEX users_upstream_upstream_sub ON users USING btree (upstream, upstream_sub);
ALTER TABLE ONLY refresh_tokens
    ADD CONSTRAINT fk_refresh_tokens_grant FOREIGN KEY (grant_id) REFERENCES grants(id) ON DELETE CASCADE;
INSERT INTO gatehouse_migrations (id) VALUES ('SCHEMA_INIT');
