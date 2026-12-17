# Configuration

[← Back to the README](../README.md)

Gatehouse reads one YAML file. [`gatehouse.example.yaml`](../gatehouse.example.yaml) is a commented, working example to start from.

- `${NAME}` is replaced from the environment, and an unset variable is an error. The
  replacement also happens inside YAML comments, so don't write `${...}`-style names there.
- Unknown keys are an error.
- Relative paths are relative to the config file.
- Durations use Go syntax: `10m`, `24h`, `1h30m`. There is no `d` unit, so write 14 days as
  `336h`.
- Secrets can come from files (`client_secret_file`, `secret_file`, `password_file`,
  `token_file`), which suits Docker secrets.

## Issuer, listen, data

| Key | Default | |
|---|---|---|
| `issuer` | required | The public URL (with [realms](#realms), each realm has its own). https, or http for localhost only. It may have a path (`https://example.com/auth`). Every endpoint lives under it. ASCII letters, digits and `- . _ ~ / %` only, so links in emails read the same as where they go: write an internationalised domain in punycode (`xn--...`). |
| `listen` | `:8080` | |
| `data_dir` | `data` | Holds the SQLite database, the keys and `secret.key`. |
| `database` | `<data_dir>/gatehouse.db` | A SQLite file, or a PostgreSQL URL such as `postgres://gatehouse:${DB_PASSWORD}@db.internal/gatehouse?sslmode=verify-full`. See [Databases](#databases). |
| `secret_key_file` | `<data_dir>/secret.key` | Encrypts TOTP secrets. Generated if missing. Back it up with the database. |
| `trusted_proxies` | none | CIDRs or addresses whose `X-Forwarded-For` is trusted. |

## Databases

Gatehouse runs on **SQLite** or **PostgreSQL** (13 or later). The schema is created on first
start and upgraded on later ones, on either.

- **SQLite** is the default: one file, `<data_dir>/gatehouse.db`, with no server to run.
  It suits one Gatehouse instance. Back up the file with `secret.key`. The empty
  `gatehouse.db.lock` beside it lets the server and the CLI open the file together; it
  needs no backup. The folder must be on a file system with file locks (not some network
  mounts).
- **PostgreSQL** suits running several instances behind a load balancer, or a database you
  already back up and monitor. Set `database` to a URL. Put the password in an environment
  variable (`${DB_PASSWORD}`), percent-encoded if it contains `@ : / ? # %`. The user needs
  to create tables in its schema the first time.

```yaml
database: postgres://gatehouse:${DB_PASSWORD}@db.internal:5432/gatehouse?sslmode=verify-full
```

- **TLS.** A URL for a server on another host must set `sslmode`: `verify-full` checks the
  server's certificate, and `disable` is for a private network without TLS. Left out (or
  set to `prefer` or `allow`), the driver would try TLS without checking anything and fall
  back to plain text, so Gatehouse refuses to start. The check reads the URL as the driver
  does, `?host=` and `PGHOST` included. Write the settings as a URL: `key=value` strings
  are refused, and so are URLs with a `#` or with an unencoded `@` or `?` in the password.
- **A schema of its own.** Gatehouse's tables (`users`, `sessions`, `grants` and so on) and
  its `gatehouse_migrations` table go in the URL's schema, `public` unless the URL adds
  `search_path=<schema>`. In a database shared with other programs, give Gatehouse a
  schema.
- **Starting several instances.** The first to start creates or upgrades the schema while
  the others wait. Every instance needs the same `issuer`, the same signing keys and the
  same `secret.key`: create them on one, then copy `data_dir` (or mount one volume).
- **Limits per instance.** Guess counting, lockouts and registration caps are kept in the
  database, so they hold across instances. The request rate limits, the hourly email
  quota and the "at most once" security notices are kept in each instance's memory, so with
  three instances each allows three times as much. Rate-limit at the load balancer too.

`gatehouse check-config` says which kind of database a config uses. The CLI's admin commands
use the same database, so they work from any host that can reach it.

## Realms

A realm is a tenant: its own issuer, signing keys, upstreams, clients, resources, roles,
users, sessions, grants, admin token and audit log. One Gatehouse can serve several realms
from one listener and one database. A config without `realms` is one realm, `default`.

```yaml
listen: ":8080"
database: postgres://gatehouse:${DB_PASSWORD}@db.internal/gatehouse?sslmode=verify-full
smtp: {host: smtp.example.com, from: "Sign-in <id@example.com>"}
upstreams:
  - {id: google, issuer: https://accounts.google.com, client_id: ..., client_secret_file: google.secret}
admin: {token_hash: "sha256:..."}          # works in every realm

realms:
  - id: default
    issuer: https://id.example.com
    clients: [...]
  - id: acme
    issuer: https://id.example.com/realms/acme   # or https://acme.example.com
    local: {signup: domains, signup_domains: [acme.example]}
    admin: {token_hash: "sha256:..."}      # acme's own admin token
    clients: [...]
    roles: {admin: {emails: [ops@acme.example]}}
```

**Inheritance.** Every setting at the top level is inherited by each realm, which can
override it. Mappings are merged key by key (a realm's `tokens: {access_ttl: 5m}` keeps the
other token settings), and anything else, a list or a value, is replaced (a realm's
`upstreams` replaces the whole list; `upstreams: []` gives it none).

**What goes where.**

| | |
|---|---|
| Top level only | `listen`, `data_dir`, `database`, `secret_key_file`, `trusted_proxies`, `rate_limits`, `ui.dir`, `ui.themes_dir`. |
| Realms only | `issuer`, `clients`, `resources`, `roles`, `signing.keys_dir`, `signing.previous_keys`. With `realms`, these are refused at the top level. |
| `admin` | At the top level, a token for the admin API of every realm. In a realm, a token for that realm only. |
| Everything else | Inherited, and can be set per realm: `upstreams`, `signing.algorithms`, `signing.default`, `local`, `passkeys`, `account`, `smtp`, `cimd`, `dcr`, `tokens`, `ui.theme`. |

**Realm IDs** are 1-63 lowercase letters, digits, `-` and `_`. The ID names the realm in
the database, so don't rename one: its users stay under the old ID. Data from before realms
existed is in realm `default`, so to add realms to a running Gatehouse, keep the current
issuer as a realm with `id: default`. Removing a realm from the config stops serving it,
but its data stays in the database.

**Issuers.** Each realm needs its own issuer. Realms can share a host and differ by path
(`https://id.example.com` and `https://id.example.com/realms/acme`) or have hosts of their own.
When the hosts differ, requests are routed by host as well as path, so a reverse proxy in
front must pass the `Host` header on. Realms are told apart by host name and path, never by
port. A realm can't sit directly under another's path at one of that realm's own routes
(`/token`, `/ui`, `/api` and so on). `/healthz` answers for the whole server on any host.

**Keys.** Each realm signs with its own keys, so a token from one realm never verifies at
another. The `default` realm keeps its keys in `<data_dir>/keys`, as without realms; other
realms use `<data_dir>/realms/<id>/keys`. Two realms can't share a `keys_dir`.

**What is separate.** Users belong to one realm. The same Google account, or the same
email address, makes a separate account in each realm, with its own password, factors and
sessions, and nothing one realm issues (a session, code, refresh token, email link or
registered client) is accepted by another. Each realm's cookies have their own name
(`gh_session-<id>`; `default` keeps `gh_session`). A client ID only has to be unique within
its realm.

**What is shared.** The database, `secret.key` (which encrypts TOTP secrets), the rate
limits and hourly email quota (counted across all realms, so adding realms doesn't multiply
them) and the fetched client metadata documents (each realm still applies its own `cimd` rules to them). Passkeys
are bound to `passkeys.rp_id`, the issuer's host by default, so realms on one host offer the
same passkeys in the browser. A realm only accepts its own users' passkeys, though.

The CLI's `users`, `grants` and `audit` commands act on one realm: pass `--realm ID` when
the config has several (see [Administration](admin.md)).

## Upstreams

```yaml
upstreams:
  - id: google                 # lowercase letters, digits, - and _; "local" and "passkey" are reserved
    name: Google               # default: the id
    issuer: https://accounts.google.com
    client_id: ${GOOGLE_CLIENT_ID}
    client_secret: ${GOOGLE_CLIENT_SECRET}   # or client_secret_file
    scopes: [openid, email, profile]         # the default
```

At the provider, register the redirect URI **`<issuer>/callback/<id>`**, for example
`https://auth.example.com/callback/google`. Gatehouse uses PKCE and a nonce upstream.

Only a verified upstream email is stored. An unverified one is dropped. If you configure
exactly one upstream and turn off both local accounts and passkeys, sign-in goes straight
to that provider. Otherwise the login page lists every way to sign in.

## Local accounts

```yaml
local:
  enabled: true                # default true
  signup: invite               # invite | domains | open; default invite
  signup_domains: [example.com]
  require_verified_email: true # default: true when smtp is set, false otherwise
  password_min_length: 10      # default 10, at least 8
  max_failed_logins: 5         # default 5
  lockout: 15m                 # default 15m
  link_ttl: 24h                # verify, email-change and admin reset links; default 24h
  reset_ttl: 1h                # forgot-password links; default 1h
  invite_ttl: 168h             # invite links; default 7 days
```

- `invite`: only admins create accounts, with the CLI or the admin API.
- `domains`: anyone with an address at `signup_domains` can sign up. This mode needs `smtp`,
  because the address must be verified.
- `open`: anyone can sign up.
- `require_verified_email` refuses password sign-in until the address is verified, and it
  needs `smtp`. Without SMTP, an address from open sign-up stays unverified, so it matches no
  `emails` or `domains` access rule.
- Password policy follows NIST 800-63B: a minimum length, at most 512 bytes, no composition
  rules, not the email or its local part, not one repeated character, not a short list of
  common passwords.

## Passkeys

```yaml
passkeys:
  enabled: true                # default true
  rp_id: auth.example.com      # default: the issuer's host; may be a parent domain of it
  rp_name: Gatehouse           # default "Gatehouse"; also used as the name in email subjects
```

`rp_id` must be a domain name. With an IP-address issuer such as `https://10.0.0.5`, set
`passkeys.enabled: false`. Use `localhost` for local testing. Passkeys are created as
discoverable credentials with user verification required.

## SMTP

```yaml
smtp:
  host: smtp.example.com       # setting host turns email on
  port: 587                    # default: 587 (starttls), 465 (tls), 25 (none)
  tls: starttls                # starttls | tls | none (a local relay only)
  username: gatehouse@example.com
  password: ${SMTP_PASSWORD}   # or password_file
  from: "Gatehouse <gatehouse@example.com>"
```

Email is used for verification, password reset, invites, email change, and notices (password
changed, email changed, account deleted). Mail is sent in the background. Without SMTP,
admins hand out links instead. See [Accounts](accounts.md).

## Account

```yaml
account:
  allow_delete: true           # default true: people may delete their own account
  allow_link: true             # default true: people may add upstream sign-ins to their account
  reauth_window: 10m           # default 10m: sensitive changes need a sign-in this recent
```

## Signing

```yaml
signing:
  default: ES256               # default ES256
  algorithms: [ES256, EdDSA, RS256]   # default: all ten
  keys_dir: data/keys          # default <data_dir>/keys
  previous_keys: ["ES256:data/keys/old-es256.pem"]
```

See [Signing algorithms](signing.md).

## Roles and access rules

An access rule (`roles.<name>`, `resources[].access`, `clients[].access`) matches a user if
any of its parts match:

| Part | Matches |
|---|---|
| `emails: [a@example.com]` | the user's email, only if it is verified |
| `domains: [example.com]` | the domain of a **verified** email (subdomains don't match) |
| `subjects: [...]` | a Gatehouse user ID, or `<upstream id>:<sub>` for a provider sign-in the user currently has linked (for example `google:1098...`). A bare provider `sub` is refused at startup. |
| `any_user: true` | everyone who can sign in |

```yaml
roles:
  admin: {emails: [you@example.com]}       # access tokens get "roles": ["admin"]
```

Roles go into every access token as `roles`, and into ID tokens and userinfo when the
`roles` scope is granted. Disabled users can't sign in, get tokens or refresh them.

## Resources

```yaml
resources:
  - url: https://api.example.com/notes   # becomes the access token's aud
    name: Notes API
    scopes: [notes:read, notes:write]                # scopes clients may request for it
    access: {domains: [example.com]}   # required
    signing_alg: RS256                 # optional; default signing.default
    theme: mine                        # optional
```

The URL must be https (http for localhost only), with no query or fragment. Gatehouse
lowercases the scheme and host and drops a trailing slash. Resource servers must check `aud`
against exactly this form. An authorization request names at most one resource. When it asks
for no scopes, it gets the resource's `scopes`.

## Clients

```yaml
clients:
  - client_id: notes
    name: Notes
    secret_hash: sha256:...           # from `gatehouse secret`; or secret_file; neither = public client
    redirect_uris: [https://notes.example.com/auth/callback]
    post_logout_redirect_uris: [https://notes.example.com/]
    access: {any_user: true}          # required
    first_party: true                 # skip consent (never for loopback redirect URIs)
    scopes: [notes:admin]             # extra scopes besides openid profile email roles offline_access
    resources: [https://api.example.com/notes]   # resources it may request; empty = any
    signing_alg: EdDSA                # its ID tokens, and its access tokens when no resource is requested
    theme: notes
```

- Redirect URIs must be https, http on a loopback address, or a reverse-domain custom
  scheme (`com.example.app:/cb`). They can't contain wildcards or fragments.
- `client_id` can't be a URL, because URL client IDs are metadata documents.
- Client authentication can be `client_secret_basic`, `client_secret_post`, or `none` for a
  public client.
- A configured client may leave out `resource`. Its access token's `aud` is then its own
  `client_id`.

## CIMD (client metadata documents)

A `client_id` that is an `https://` URL is treated as a Client ID Metadata Document: Gatehouse
fetches the URL and uses the document as the client's registration. No host is trusted by
default, so the feature is off until `allowed_hosts` names one.

| Key | Default | |
|---|---|---|
| `cimd.enabled` | `true` when `allowed_hosts` is set | |
| `cimd.allowed_hosts` | none | Hosts whose documents Gatehouse will fetch. |
| `cimd.consent_skip_hosts` | none | Treated as first party, except with loopback redirects. |
| `cimd.redirect_hosts` | `[]` | Hosts redirect URIs may use besides the `client_id`'s own host. |
| `cimd.allow_loopback_redirects` | `true` | Loopback redirect URIs, which native apps and CLIs use. Consent is always shown for them. |
| `cimd.theme` | none | Theme for CIMD clients. |
| `cimd.max_bytes`, `timeout`, `cache_min`, `cache_max`, `negative_cache` | 16 KiB, 5s, 5m, 24h, 1m | Fetch limits and caching. The document's `Cache-Control max-age` is clamped to the range. |

A metadata document is accepted only if all of these hold:

- Its `client_id` equals its URL, and it has a `client_name` and `redirect_uris`.
- It contains no secret, and its `token_endpoint_auth_method` is `none`.
- Its grant types are `authorization_code` and optionally `refresh_token`.
- `response_types`, if present, is `["code"]`.
- `id_token_signed_response_alg`, if present, is an enabled asymmetric algorithm.

CIMD and DCR clients **must** send `resource`, so their tokens are always bound to an
audience.

## DCR (dynamic client registration)

| Key | Default | |
|---|---|---|
| `dcr.enabled` | `false` | Serves `POST <issuer>/register` (RFC 7591) and adds `registration_endpoint` to discovery. |
| `dcr.redirect_hosts` | none | https redirect hosts allowed. With none, only loopback redirects can register. |
| `dcr.allow_loopback_redirects` | `true` | |
| `dcr.max_clients` | `50` | Clients that haven't completed an authorization yet are limited: 5 per network (IPv4 address or IPv6 /64), 10 per IPv6 /48, and half the table in all, so they can't crowd out clients in use. At a limit, a registration replaces the oldest such client that is more than 30 minutes old (the registrant network's own first). One younger than that, which may be mid-sign-in, is never replaced. These limits protect the database, not availability: someone with about 25 addresses can keep the unused half full. Clients unused for a day after registering, or idle for 90 days (or `refresh_absolute_ttl` if longer), are removed. Open registration can't be made safe against a patient attacker with many networks. Deployments that care should prefer client ID metadata documents. |

Registered clients may set `token_endpoint_auth_method` (`none`, `client_secret_basic` or
`client_secret_post`) and `id_token_signed_response_alg`. Gatehouse stores their secrets
hashed.

## Tokens

| Key | Default |
|---|---|
| `tokens.access_ttl` | `10m` |
| `tokens.id_token_ttl` | `10m` |
| `tokens.refresh_sliding_ttl` | 14 days (`336h`). Must not exceed the absolute TTL. |
| `tokens.refresh_absolute_ttl` | 90 days (`2160h`) |
| `tokens.code_ttl` | `2m` |
| `tokens.interaction_ttl` | `15m`: how long a sign-in or consent page stays usable |
| `tokens.session_idle_ttl` | `24h` |
| `tokens.session_max_ttl` | 14 days (`336h`) |

A refresh token is issued with every authorization code exchange.

## UI

| Key | Default | |
|---|---|---|
| `ui.theme` | `default` | The default theme. |
| `ui.themes_dir` | none | Your theme folders. |
| `ui.dir` | none | Serve your own UI build instead of the embedded one. |

## Rate limits

These limits are per client IP, per minute.

| Key | Default | Covers |
|---|---|---|
| `rate_limits.authorize` | 60 | `/authorize`, upstream login and callback, `/resume`, `/account` |
| `rate_limits.token` | 120 | `/token`, `/revoke` |
| `rate_limits.api` | 120 | the UI's JSON API, `/userinfo`, `/logout`, the admin API |
| `rate_limits.register` | 10 | `/register` |
| `rate_limits.login` | 20 | password, second factor, passkey sign-in, sign-up, email links, password change |

## Admin

| Key | |
|---|---|
| `admin.token_hash` | `sha256:<hex>` of the admin bearer token, from `gatehouse secret`. |
| `admin.token_file` | Or the plaintext token, in a file. |

Without either, the admin API is off. The CLI works regardless. With [realms](#realms), the
top-level `admin` is a token for every realm's admin API, and a realm's own `admin` is a
token for that realm only.
