-- Password and second-factor guesses, counted before they are checked (so a burst can't
-- slip past the limit). source is the client network (an IPv4 address or IPv6 /64), or
-- '*' for the account-wide ceiling.
CREATE TABLE login_throttle (
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    source       TEXT NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (user_id, source)
);

-- Dynamically registered clients that are never used are removed.
ALTER TABLE dcr_clients ADD COLUMN used_at INTEGER;

