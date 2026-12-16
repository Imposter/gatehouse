package migrate

// Column helpers, to keep the table definitions readable.

// text is a NOT NULL text column; def is its default (nil for none).
func text(name string, def ...any) Column    { return col(name, Text, true, def) }
func integer(name string, def ...any) Column { return col(name, Int, true, def) }
func boolean(name string, def bool) Column {
	return Column{Name: name, Type: Bool, NotNull: true, Default: def}
}
func bytes(name string) Column { return Column{Name: name, Type: Bytes, NotNull: true} }

// optInt is a nullable integer (a time that may not have happened yet).
func optInt(name string) Column { return Column{Name: name, Type: Int} }

func key(name string) Column { return Column{Name: name, Type: Text, PrimaryKey: true} }

// userRef is a NOT NULL reference to users (id); deleting the user deletes the row.
func userRef(name string) Column {
	return Column{Name: name, Type: Text, NotNull: true, References: "users (id)"}
}

func col(name string, t Type, notNull bool, def []any) Column {
	c := Column{Name: name, Type: t, NotNull: notNull}
	if len(def) > 0 {
		c.Default = def[0]
	}
	return c
}

// All is every migration, in order. Never edit one that has shipped: add a new one.
var All = []Migration{
	{Version: "001_init", Ops: []Op{
		// Secrets (session IDs, codes, refresh tokens, interaction IDs) are stored as SHA-256 hashes.
		CreateTable(Table{Name: "users", Columns: []Column{
			key("id"),
			text("upstream"),
			text("upstream_sub"),
			text("email", ""),
			boolean("email_verified", false),
			text("name", ""),
			text("picture", ""),
			integer("created_at"),
			integer("last_login_at"),
			boolean("disabled", false),
		}, Unique: [][]string{{"upstream", "upstream_sub"}}}),
		CreateIndex("users_email", "users", "email"),

		CreateTable(Table{Name: "sessions", Columns: []Column{
			key("id_hash"),
			userRef("user_id"),
			text("csrf"),
			text("upstream"),
			integer("auth_time"),
			integer("created_at"),
			integer("last_seen_at"),
			integer("expires_at"),
			text("user_agent", ""),
			text("ip", ""),
			optInt("revoked_at"),
		}}),
		CreateIndex("sessions_user", "sessions", "user_id"),

		CreateTable(Table{Name: "interactions", Columns: []Column{
			key("id_hash"),
			text("kind"),
			text("params"),
			text("browser_hash"),
			text("csrf"),
			text("upstream_id", ""),
			text("upstream_state_hash", ""),
			text("upstream_nonce", ""),
			text("upstream_verifier", ""),
			text("user_id", ""),
			text("session_hash", ""),
			integer("created_at"),
			integer("expires_at"),
			optInt("completed_at"),
		}}),
		CreateIndex("interactions_state", "interactions", "upstream_state_hash"),

		CreateTable(Table{Name: "auth_codes", Columns: []Column{
			key("code_hash"),
			text("client_id"),
			text("user_id"),
			text("session_hash"),
			text("redirect_uri"),
			text("code_challenge"),
			text("scopes"),
			text("resource"),
			text("nonce"),
			integer("auth_time"),
			integer("created_at"),
			integer("expires_at"),
			optInt("used_at"),
			text("grant_id", ""),
		}}),

		CreateTable(Table{Name: "grants", Columns: []Column{
			key("id"),
			text("client_id"),
			userRef("user_id"),
			text("resource"),
			text("scopes"),
			integer("auth_time"),
			integer("created_at"),
			integer("last_used_at"),
			integer("absolute_expires_at"),
			optInt("revoked_at"),
			text("revoked_reason", ""),
		}}),
		CreateIndex("grants_user", "grants", "user_id"),
		CreateIndex("grants_client", "grants", "client_id"),

		CreateTable(Table{Name: "refresh_tokens", Columns: []Column{
			key("token_hash"),
			{Name: "grant_id", Type: Text, NotNull: true, References: "grants (id)"},
			integer("created_at"),
			integer("expires_at"),
			optInt("used_at"),
		}}),
		CreateIndex("refresh_tokens_grant", "refresh_tokens", "grant_id"),

		CreateTable(Table{Name: "consents", Columns: []Column{
			userRef("user_id"),
			text("client_id"),
			text("resource"),
			text("scopes"),
			integer("granted_at"),
		}, PrimaryKey: []string{"user_id", "client_id", "resource"}}),

		CreateTable(Table{Name: "dcr_clients", Columns: []Column{
			key("client_id"),
			text("secret_hash", ""),
			text("metadata"),
			integer("created_at"),
		}}),

		CreateTable(Table{Name: "cimd_cache", Columns: []Column{
			key("client_id"),
			text("document"),
			integer("fetched_at"),
			integer("expires_at"),
		}}),

		CreateTable(Table{Name: "audit", Columns: []Column{
			{Name: "id", AutoID: true},
			integer("ts"),
			text("event"),
			text("client_id", ""),
			text("user_id", ""),
			text("resource", ""),
			text("grant_id", ""),
			text("ip", ""),
			text("detail", ""),
		}}),
		CreateIndex("audit_ts", "audit", "ts"),
	}},

	{Version: "002_accounts", Ops: []Op{
		// Local accounts, linked sign-ins, second factors and email links.
		AddColumn("users", boolean("profile_locked", false)),
		AddColumn("sessions", text("amr", "")),
		AddColumn("auth_codes", text("amr", "")),
		AddColumn("interactions", text("pending_user_id", "")),
		AddColumn("interactions", text("pending_amr", "")),

		// Every way a user signs in with an upstream provider. users.upstream/upstream_sub
		// stay as the identity the account was created with ("local" for password sign-ups).
		CreateTable(Table{Name: "identities", Columns: []Column{
			key("id"),
			userRef("user_id"),
			text("upstream"),
			text("upstream_sub"),
			text("email", ""),
			integer("created_at"),
			integer("last_login_at"),
		}, Unique: [][]string{{"upstream", "upstream_sub"}}}),
		CreateIndex("identities_user", "identities", "user_id"),
		Exec(`INSERT INTO identities (id, user_id, upstream, upstream_sub, email, created_at, last_login_at)
    SELECT id, id, upstream, upstream_sub, email, created_at, last_login_at FROM users WHERE upstream <> 'local'`),

		// Argon2id hashes. (failed_count and locked_until are unused since 003.)
		CreateTable(Table{Name: "passwords", Columns: []Column{
			{Name: "user_id", Type: Text, PrimaryKey: true, References: "users (id)"},
			text("hash"),
			integer("changed_at"),
			integer("failed_count", 0),
			integer("locked_until", 0),
		}}),

		// TOTP secrets are encrypted (AES-GCM, key in secret_key_file). last_step stops replays.
		CreateTable(Table{Name: "totp", Columns: []Column{
			{Name: "user_id", Type: Text, PrimaryKey: true, References: "users (id)"},
			bytes("secret"),
			integer("created_at"),
			integer("last_step", 0),
		}}),

		CreateTable(Table{Name: "recovery_codes", Columns: []Column{
			userRef("user_id"),
			text("code_hash"),
			integer("created_at"),
			optInt("used_at"),
		}, PrimaryKey: []string{"user_id", "code_hash"}}),

		CreateTable(Table{Name: "passkeys", Columns: []Column{
			key("id"),
			userRef("user_id"),
			text("name"),
			text("credential"),
			integer("created_at"),
			integer("last_used_at", 0),
		}}),
		CreateIndex("passkeys_user", "passkeys", "user_id"),

		// One-time links sent by email or handed out by an admin.
		CreateTable(Table{Name: "email_tokens", Columns: []Column{
			key("token_hash"),
			userRef("user_id"),
			text("kind"),
			text("email", ""),
			integer("created_at"),
			integer("expires_at"),
			optInt("used_at"),
		}}),

		// Short-lived state for WebAuthn ceremonies and pending TOTP enrolment.
		CreateTable(Table{Name: "challenges", Columns: []Column{
			key("key"),
			text("user_id", ""),
			text("kind"),
			bytes("data"),
			integer("expires_at"),
		}}),
	}},

	{Version: "003_security", Ops: []Op{
		// Password and second-factor guesses, counted before they are checked. source is the
		// client network (an IPv4 address or IPv6 /64), or '*' for the account-wide ceiling.
		CreateTable(Table{Name: "login_throttle", Columns: []Column{
			userRef("user_id"),
			text("source"),
			integer("failed_count", 0),
			integer("locked_until", 0),
			integer("updated_at"),
		}, PrimaryKey: []string{"user_id", "source"}}),
		// Dynamically registered clients that are never used are removed.
		AddColumn("dcr_clients", optInt("used_at")),
	}},

	{Version: "004_known_sources", Ops: []Op{
		// Networks a user has completed a sign-in from. While guesses spread over many
		// networks pause an account, its owner's known networks keep working.
		CreateTable(Table{Name: "login_sources", Columns: []Column{
			userRef("user_id"),
			text("source"),
			integer("last_ok_at"),
		}, PrimaryKey: []string{"user_id", "source"}}),
	}},

	{Version: "005_dcr_source", Ops: []Op{
		// The network that registered a client, to limit unused registrations per network.
		AddColumn("dcr_clients", text("source", "")),
	}},

	{Version: "006_wider_sources", Ops: []Op{
		// The registrant's wider network (an IPv6 /48; an IPv4 address itself), so unused
		// registrations are limited per allocation too.
		AddColumn("dcr_clients", text("source_wide", "")),
		// Set once a day-window alert has been sent for a login_throttle "day" row.
		AddColumn("login_throttle", boolean("alerted", false)),
	}},
}
