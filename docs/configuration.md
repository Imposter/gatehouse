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

Every field is listed, with its label, help, default and limits, in the
[field reference](config-reference.md). `gatehouse config explain PATH` prints the same for
one field, and `gatehouse check-config` lists each problem at its field and line, with a
suggestion for a misspelt key:

```console
$ gatehouse check-config
gatehouse: gatehouse.yaml won't load:
  lockout.duraton: lockout has no field "duraton" (did you mean duration?) (line 4)
```

Editors that read JSON Schema (VS Code with the YAML extension, JetBrains IDEs, Neovim with
`yaml-language-server`) can check the file as you type and complete its keys. Put this line at
the top of the file, or print the schema for your version with `gatehouse config schema`:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/Imposter/gatehouse/main/docs/config.schema.json
```

## Editing from the command line

`gatehouse config` changes the file in place. Only the lines a change touches are written
anew: comments, layout, quoting and `${NAME}` references elsewhere stay exactly as they are,
and a change is saved only if the whole file still passes `check-config`; if it doesn't, the
problems are listed field by field and the file is left as it was. The admin
console's [Settings](admin.md#settings) page makes the same changes.

```sh
gatehouse config explain lockout.duration   # what a field is: type, default, limits, options
gatehouse config get local.signup
gatehouse config set local.signup open
gatehouse config set local.signup_domains '[example.com, example.org]'
gatehouse config set passkeys.rp_name 'Example' --string   # a string, not YAML
gatehouse config append clients '{client_id: wiki, name: Wiki, redirect_uris: [https://wiki.example.com/cb]}'
gatehouse config set 'clients[client_id=wiki].name' 'Team wiki'
echo "$SMTP_PASSWORD" | gatehouse config set-secret smtp.password
gatehouse config unset 'roles["app.admin"]'
gatehouse config adopt --dry-run   # the database's clients, resources and roles, moved into the file
```

- A path is keys joined by dots. `[N]` picks a list entry by position and
  `[field=value]` by a field, such as `clients[client_id=wiki]` or `realms[id=acme]`. Write a key
  with dots in it in quotes: `roles["app.admin"]`.
- `set` reads VALUE as YAML, so `true`, `30s` and `[a, b]` keep their type. `--string` sets it as
  text.
- `set-secret` writes the secret to a new file under `secrets/` next to the config, readable only
  by its owner, and points `KEY_file` at it. The secret never goes in the config file.
- A value written as `${NAME}`, read from a `_file`, or shared through a YAML alias is not
  changed: change it where it comes from. A new value can't contain `${`.
- Each save keeps the file's earlier version beside it (`gatehouse.yaml.bak-<time>`, the newest
  five), and fails if the file changed since it was read.
- A running server applies the change within seconds: see [Reloading](#reloading).

## Reloading

A running server watches its config file and applies a change within a couple of seconds,
without a restart. `kill -HUP <pid>` (or `docker kill --signal HUP`) applies it at once, and
also rereads the files that secrets come from (`*_file`), which the watcher doesn't look at.

- If the changed file doesn't load, the error is logged and the running configuration stays.
  Run `gatehouse check-config` to see the error.
- `listen`, `data_dir`, `database`, `secret_key_file`, `metrics` and `telemetry` need a restart.
  A change to one of them is logged, and nothing in that change is applied until the restart.
- Everything else is applied, including adding and removing realms. Requests already in progress
  finish on the old configuration.
- Without [Redis](#redis), the rate-limit and captcha counters start again from zero after a
  reload, as they do after a restart.
- With several instances, each one watches its own copy of the file. Each records the hash of
  the file it runs in the database, and the console's dashboard warns when the instances run
  different files (or versions); see [Instances](admin.md#instances).

## Issuer, listen, data

| Key | Default | |
|---|---|---|
| `issuer` | required | The public URL (with [realms](#realms), each realm has its own). https, or http for localhost only. It may have a path (`https://example.com/auth`). Every endpoint lives under it. ASCII letters, digits and `- . _ ~ / %` only, so links in emails read the same as where they go: write an internationalised domain in punycode (`xn--...`). |
| `listen` | `:8080` | |
| `data_dir` | `data` | Holds the SQLite database, the keys and `secret.key`. |
| `database` | `<data_dir>/gatehouse.db` | A SQLite file, or a PostgreSQL URL such as `postgres://gatehouse:${DB_PASSWORD}@db.internal/gatehouse?sslmode=verify-full`. See [Databases](#databases). |
| `secret_key_file` | `<data_dir>/secret.key` | Encrypts TOTP secrets. Generated if missing. Back it up with the database. |
| `trusted_proxies` | none | CIDRs or addresses whose `X-Forwarded-For` is trusted (and, with [mTLS](#mtls-client-certificates), whose client certificate header is). |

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
  same `secret.key`: create them on one, then copy `data_dir` (or mount one volume). Give
  them the same config file too: the console's dashboard warns when the live instances run
  different ones, or different versions ([Instances](admin.md#instances)).
- **Limits across instances.** Guess counting, lockouts and registration caps are kept in
  the database, so they hold across instances. The request rate limits, the hourly email
  quota and the "at most once" security notices are kept in each instance's memory, so with
  three instances each allows three times as much, unless you set up [Redis](#redis), which
  shares them. Rate-limit at the load balancer too.
- **Email.** Queued mail is in the database, and every instance's worker sends it, so it
  survives restarts and any instance sends what another queued. See [Email](#email).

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
| Top level only | `listen`, `data_dir`, `database`, `secret_key_file`, `trusted_proxies`, `mtls`, `rate_limits`, `redis`, `metrics`, `telemetry`, `ui.dir`, `ui.themes_dir`. |
| Realms only | `issuer`, `clients`, `resources`, `roles`, `saml`, `saml_service_providers`, `signing.keys_dir`, `signing.previous_keys`. With `realms`, these are refused at the top level. |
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
(`/token`, `/ui`, `/api` and so on). `/healthz` and `/readyz` answer for the whole server on any host.

**Keys.** Each realm signs with its own keys, so a token from one realm never verifies at
another. The `default` realm keeps its keys in `<data_dir>/keys`, as without realms; other
realms use `<data_dir>/realms/<id>/keys`. Two realms can't share a `keys_dir`.

**What is separate.** Users belong to one realm. The same Google account, or the same
email address, makes a separate account in each realm, with its own password, factors and
sessions, and nothing one realm issues (a session, code, refresh token, email link or
registered client) is accepted by another. Each realm's cookies have their own name
(`gh_session-<id>`; `default` keeps `gh_session`). A client ID only has to be unique within
its realm.

**What is shared.** The database, `secret.key` (which encrypts TOTP secrets and queued
mail), the rate limits and hourly email quota (counted across all realms, so adding realms
doesn't multiply them, and kept in [Redis](#redis) when it is set up) and the fetched client metadata documents (each realm still applies its own `cimd` rules to them). Passkeys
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
to that provider. Otherwise the login page lists every way to sign in. Each provider's
button carries `data-provider="<id>"`, so a theme's CSS can give it an icon.

### Plain OAuth 2.0 providers and presets

Providers that don't speak OpenID Connect (GitHub, Discord, Facebook, X) are
`type: oauth2`: there is no discovery and no ID token, so Gatehouse calls the provider's
user info API with the access token and reads the profile from the fields you map. A
`preset` fills in a well-known provider, so most configurations are just this:

```yaml
upstreams:
  - id: github
    preset: github             # google | apple | github | gitlab | discord | facebook | x
    client_id: ${GITHUB_CLIENT_ID}
    client_secret: ${GITHUB_CLIENT_SECRET}
```

| Preset | Type | Account ID (`sub`) | Email |
|---|---|---|---|
| `github` | oauth2 | the numeric user `id` | from `/user/emails`: the primary address, only if verified |
| `gitlab` | oidc | the ID token's `sub` | the ID token's, if verified. `issuer` defaults to `https://gitlab.com`; set it for a self-hosted GitLab |
| `discord` | oauth2 | the user `id` (snowflake) | `email`, if `verified` is true |
| `facebook` | oauth2 | the app-scoped `id` | none: the Graph API doesn't say if it is verified (see `trust_email`) |
| `x` | oauth2 | `data.id` | none: X doesn't share it by default |

Anything a preset sets can be overridden, for example the endpoints of GitHub Enterprise
Server (`https://ghe.example.com/login/oauth/authorize`, `.../api/v3/user`, and so on). A
provider without a preset is configured in full:

```yaml
upstreams:
  - id: example
    name: Example
    type: oauth2
    client_id: ${EXAMPLE_CLIENT_ID}
    client_secret: ${EXAMPLE_CLIENT_SECRET}
    authorization_endpoint: https://example.com/oauth/authorize
    token_endpoint: https://example.com/oauth/token
    userinfo_endpoint: https://api.example.com/me       # GET, with the access token as a Bearer token
    # emails_endpoint: https://api.example.com/me/emails  # a GitHub-style [{email, primary, verified}] list
    scopes: [profile, email]
    token_endpoint_auth_method: client_secret_basic     # the default | client_secret_post | none (public client)
    pkce: true                                          # the default: S256
    claims:                                             # user info fields; dotted paths reach nested objects
      sub: id                                           # required: the stable account ID
      email: email
      email_verified: email_verified                    # a boolean (or "true") field
      name: name
      picture: avatar.url
      preferred_username: login                         # also the name when name is empty
    # trust_email: false
```

- **`claims.sub` must be the provider's stable account ID**, a number or opaque string that
  is never reassigned. Never an email or a username: those change hands, and the next owner
  would sign in to the old owner's Gatehouse account. A path ending in `email`, or the same
  as `email` or `preferred_username`, is refused. A numeric ID is kept exactly as its
  digits; an ID that is missing, empty, fractional or not a string or number fails the
  sign-in.
- **Email.** The email is used only if the provider says it is verified: through
  `claims.email_verified`, or, with `emails_endpoint`, only the primary address marked
  verified (the profile's own `email` field is then ignored). Without either, the email is
  dropped, unless you set `trust_email: true`, which counts the mapped address as verified.
  Only set it for a provider that only ever returns addresses it has confirmed: an
  unverified address taken as verified lets whoever controls it at the provider claim that
  address here.
- The endpoints must be https (http only for `localhost`), and a redirect away from https
  is refused. State and PKCE protect the flow as with OIDC providers; there is no nonce,
  since there is no ID token. A user info response over 1 MiB is refused. A picture that
  isn't an https URL is dropped.
- Plain OAuth 2.0 has no `prompt` or `max_age`, so Gatehouse can't ask such a provider for
  a fresh sign-in: re-authentication there can be answered by the provider session already
  in the browser, and a sign-in through one never confirms an email link.
- `type: oidc` (the default) is for OpenID Connect providers, discovered from `issuer`; the
  `type: oauth2` settings are refused on it. Google, GitLab and Microsoft are OpenID Connect
  providers (for Microsoft, a tenant's issuer,
  `https://login.microsoftonline.com/<tenant id>/v2.0`; personal accounts are the tenant
  `9188040d-6c67-4c5b-b112-36a304b66dad`).
- [Google](#google) and [Sign in with Apple](#sign-in-with-apple) have presets too.

### Google

```yaml
upstreams:
  - id: google
    preset: google
    client_id: ${GOOGLE_CLIENT_ID}
    client_secret: ${GOOGLE_CLIENT_SECRET}
```

The preset is OpenID Connect with Google's issuer. Setting `issuer: https://accounts.google.com`
yourself is the same thing. In the Google Cloud console, create an OAuth client of type *Web
application* and register `<issuer>/callback/<id>` as an authorized redirect URI.

- Google has no `prompt=login`. When Gatehouse needs a fresh sign-in ("confirm it's you"), it asks
  Google for the account chooser instead: the person has to pick their account, but Google may
  not ask for the password. If that isn't enough for you, ask for a
  [second factor](#mfa-policy-and-terms). A sign-in with Google confirms no email link.
- Google Workspace accounts have an `hd` claim with their domain, which a
  [claim mapper](#claim-mappers) can pass on to apps.

### Sign in with Apple

`preset: apple` signs people in with their Apple account. Apple's client secret is a JWT that
expires, so Gatehouse is given the key instead and signs a secret for each request, valid for
five minutes.

```yaml
upstreams:
  - id: apple
    preset: apple                       # or type: apple
    client_id: com.example.web          # the Services ID
    apple:
      team_id: DEF123GHIJ
      key_id: ABC123DEFG
      private_key_file: /run/secrets/apple-signin.p8   # or private_key: "${APPLE_PRIVATE_KEY}"
    # name: Apple                       # the default
    # scopes: [name, email]             # the default
```

`private_key` takes the contents of the `.p8` file, headers included. In an environment
variable its line breaks may be spaces or `\n`; put the reference in double quotes.

**In your Apple developer account** (Certificates, Identifiers & Profiles; it needs a paid
membership):

1. An **App ID** with the *Sign in with Apple* capability, enabled as a primary App ID. Apple
   asks for one even if you only have a website.
2. A **Services ID** (Identifiers, +, Services IDs). Its identifier is `client_id`. Enable
   *Sign in with Apple* on it and press Configure: choose the primary App ID, and under Website
   URLs enter the issuer's domain (`auth.example.com`) and the return URL
   **`<issuer>/callback/<id>`** (`https://auth.example.com/callback/apple`). Apple takes neither
   `localhost`, an IP address nor http. Each realm has a return URL of its own.
3. A **key** (Keys, +) with *Sign in with Apple* enabled, for the same primary App ID. Its Key ID
   is `key_id`. Keep the `.p8` file safe: it is what lets Gatehouse act as you at Apple. To
   replace a key, make a second one, change the configuration, then revoke the first.
4. The **Team ID** (Membership details) is `team_id`.
5. If Gatehouse sends email: register the domain or address it sends from, under Services,
   *Sign in with Apple for Email Communication*, and give the domain an SPF record (or DKIM).
   Otherwise Apple bounces mail to people who hide their address.

What is different about Apple:

- **The account** is the ID token's `sub`, never the address. It is the same for every app of
  your team, and another one for another team.
- **The address** may be a relay address (`...@privaterelay.appleid.com`), if the person chose to
  hide theirs. It works like any other, but doesn't match access rules by domain. Claim mappers
  can read `is_private_email`, always as a boolean.
- **The name** comes only the first time someone signs in, and outside the signed ID token, so
  it is used as a display name and nothing else. Later sign-ins leave it as it is.
- **Deleting an account** (or unlinking Apple) revokes the person's tokens at Apple, as Apple
  asks. Gatehouse keeps the refresh token for that alone, encrypted with `secret_key_file`. If
  Apple can't be reached it is tried again for a week, by any instance, so leave the upstream
  configured until deletions are done. The audit log has `upstream_token_revoked` and
  `upstream_token_revoke_failed`.
- Apple documents no `prompt` or `max_age`, so Gatehouse can't ask it for a fresh sign-in, and a
  sign-in through it doesn't confirm an email link. It documents no PKCE either: the nonce ties
  the code to the sign-in instead.
- Apple's server-to-server notifications (a deleted Apple account, a relay address turned off)
  aren't handled.
- Apple has [rules for the button](https://developer.apple.com/design/human-interface-guidelines/sign-in-with-apple):
  style `[data-provider="apple"]` in your [theme](theming.md).

How the answer is tied to the browser is in
[Security](security.md#sign-in-with-apple).

### SAML identity providers

`type: saml` signs people in at an external SAML 2.0 identity provider (ADFS, Okta, Entra ID,
Shibboleth), with Gatehouse as the service provider: its entity ID and metadata are at
`<issuer>/saml/sp/<id>` and its assertion consumer service is `<issuer>/saml/acs/<id>`.

```yaml
upstreams:
  - id: corp
    type: saml
    saml:
      metadata_url: https://idp.corp.example/metadata   # or metadata_file
      subject: employeeID        # a stable ID attribute; default the NameID
      email: mail                # verified only with trust_email
      name: displayName
      groups: memberOf
```

The settings, and the checks every response must pass, are in [SAML](saml.md#gatehouse-as-a-service-provider-saml-upstreams).

## LDAP and SCIM

Per realm, off unless set. `ldap:` lists LDAP and Active Directory directories that users
sign in to with their directory password, with groups, attributes and an optional sync.
`scim:` lets an identity provider (Entra ID, Okta) provision users and groups at
`<issuer>/scim/v2`. Every key is in [Directories](directory.md).

```yaml
ldap:
  - id: corp
    preset: active_directory
    url: ldaps://dc1.corp.example.com
    bind_dn: CN=gatehouse,OU=Service Accounts,DC=corp,DC=example,DC=com
    bind_password_file: secrets/ldap-bind
    users: {base_dn: "OU=People,DC=corp,DC=example,DC=com"}
    groups: {map: {"CN=Engineering,OU=Groups,DC=corp,DC=example,DC=com": engineering}}
    sync: {interval: 1h}
scim:
  clients:
    - {id: entra, token_hash: "sha256:..."}
```

A realm may have directories and no upstreams or local accounts.

## Local accounts

```yaml
local:
  enabled: true                # default true
  signup: invite               # invite | domains | open; default invite
  signup_domains: [example.com]
  require_verified_email: true # default: true when email is set up, false otherwise
  password_min_length: 10      # default 10, at least 8
  max_failed_logins: 5         # default 5
  lockout: 15m                 # default 15m
  notify_user: true            # default true: email the owner when guessing pauses password
                               # sign-in from new networks, or a day's wrong passwords pile up
  link_ttl: 24h                # verify, email-change and admin reset links; default 24h
  reset_ttl: 1h                # forgot-password links; default 1h
  invite_ttl: 168h             # invite links; default 7 days
  email_code:                  # passwordless sign-in with an emailed code; needs email
    enabled: false             # default false
    ttl: 10m                   # default 10m, 1m to 1h
    length: 6                  # digits, 6 to 8; default 6
    second_factor: false       # also offer an emailed code as a second step; default false
    signup: false              # someone new signs up with the code, without a password; default false
  magic_link:                  # adds a sign-in link to the same email; needs email
    enabled: false             # default false
    ttl: 15m                   # default 15m, 1m to 1h
```

- `invite`: only admins create accounts, with the CLI or the admin API.
- `domains`: anyone with an address at `signup_domains` can sign up. This mode needs `smtp`,
  because the address must be verified.
- `open`: anyone can sign up.
- `require_verified_email` refuses password sign-in until the address is verified, and it
  needs email (`smtp`, `sendgrid` or `twilio_email`). Without it, an address from open sign-up stays unverified, so it matches no
  `emails` or `domains` access rule.
- `password_min_length` is the older name of `passwords.min_length` (below); set one. The
  password policy is under `passwords`.
- `max_failed_logins` and `lockout` are the per-network throttle (see
  [Security](security.md#lockout)). The account-wide lockout is the separate
  [`lockout`](#account-lockout) section.
- `email_code` adds "Email me a code" to the sign-in page. Someone enters an address and
  gets a code that signs them in to that one sign-in, in that browser. The answer is the
  same whether or not the address has an account, and nothing is sent to an address
  without a confirmed account. A code works once and allows 5 guesses; guesses count
  toward the [lockout](#account-lockout) and the per-network throttle like passwords. The
  method is in `amr` as `otp email`. An account with TOTP or a passkey still has to use it
  after the code.
- `magic_link` puts a link in the same email. The link only signs in from the browser that
  asked for it; opened anywhere else (another device, a mail scanner, someone the email
  was forwarded to) it signs nobody in and says to type the code instead. `amr` is `email`.
  See [Security](security.md#sign-in-by-email).
- `email_code.second_factor` (never after signing in by email, which proves the same mailbox)
  offers an emailed code as the second step next to TOTP,
  passkeys and SMS. It is weaker (see [Security](security.md#sign-in-by-email)), and it is
  never asked for on its own: an account with no other factor has no second step.
- `email_code.signup` lets someone new sign up with the emailed code alone. See below.

### Sign-up without a password

With `email_code.signup`, someone new enters an address, gets a code and types it in (or
opens the link, with `magic_link`), and has an account with a confirmed address and no
password. The sign-up page asks for the address only, and offers a password as the
alternative.

```yaml
local:
  signup: open                 # or domains, with signup_domains
  email_code: {enabled: true, signup: true}
```

- It follows `signup`: with `invite` nobody new gets an account, and with `domains` only
  addresses at `signup_domains` do. It needs `email_code` or `magic_link` on.
- The account is made when the code comes back, not when it is asked for, so typing in
  someone else's address creates nothing and takes nothing from them. See
  [Security](security.md#sign-in-by-email).
- An address that can neither sign in nor sign up gets the same page as any other, and no
  email.
- An invited person who signs up this way gets the invited account, with its roles and groups.
- The sign-up asks for no name and no [attributes](#custom-user-attributes). Those marked
  `required_at_signup` are asked for before the person goes back to the app, like the terms and
  a required second factor ([Required actions](accounts.md#required-actions)).
- An address at an [organization's](organizations.md) domain is sent to the organization's
  provider, as from the password form.
- Where [`captcha.on`](#captcha) lists `signup` but not `email_code`, asking for a code needs
  the `signup` captcha.
- The tokens' `amr` is that of any emailed code, `otp email` (or `email` for the link).

## Passwords

The policy for every new password: sign-up, a change, a reset and an invitation. It follows
[NIST SP 800-63B rev. 4](https://pages.nist.gov/800-63-4/sp800-63b.html) §3.1.1.2: length
matters, composition rules don't, and passwords that are common, expected or known from
breaches are refused.

```yaml
passwords:
  min_length: 10               # default: local.password_min_length (10); at least 8
  max_length: 512              # default 512 characters; between 64 and 4096
  require_classes: 0           # default 0; 1-4: how many of lowercase, capitals, digits and
                               # symbols to mix (NIST advises against it)
  common_list: true            # default true: refuse the bundled list of common passwords
  context_words: true          # default true: refuse passwords built from the account's
                               # email, name, the realm, the issuer's host or "gatehouse"
  deny_words: [acme, rocketship] # more words, compared like the context words
  breach_check:
    enabled: false             # default false: ask Have I Been Pwned
    min_count: 1               # refuse a password seen in at least this many breaches
    fail_open: true            # default true: accept the password if the API can't be reached
    timeout: 3s                # default 3s
  wrong_password:
    notify_user: false         # default false: email the owner when a wrong password is entered
    notify_every: 1h           # at most one such email per account this often; 5m to 24h
    notify_sms: false          # default false: also text the owner's verified phone number
```

- Lengths count characters (Unicode code points), so a passphrase in any script works. Every
  character is allowed, spaces and emoji included. Passwords are compared Unicode-normalised
  (NFKC) and lowercased, and hashed as typed.
- **Common passwords**: the bundled list holds the 10,000 most frequent passwords of at least
  8 characters (from the zxcvbn frequency list, MIT licence), stored compressed in the
  binary. A password is refused if it is on the list, also with digits and symbols around it
  (`Baseball2024!` is `baseball`), or if it is one character repeated.
- **Context words**: a word of at least four letters from the account's email address (and
  its parts), its name, the realm ID, the issuer's host name and `deny_words` may appear, but
  what's left once they're taken out must still be `min_length` long. So
  `rosalind-example` is refused for `rosalind@example.com`, but
  `rosalind loves the mountains` is fine.
- **Breach check** (opt-in) uses the
  [range API](https://haveibeenpwned.com/API/v3#PwnedPasswords): only the first five hex
  digits of the password's SHA-1 leave the server (k-anonymity), with `Add-Padding: true`
  so the response's size doesn't narrow it down either. The match is made locally. If the
  API can't be reached within `timeout`, `fail_open: true` accepts the password (and logs a
  warning), `false` refuses it with `breach_check_unavailable`, which the UI shows as "try
  again in a moment". The server needs outbound access to `api.pwnedpasswords.com`.
- A refused password gets one of `weak_password` (length), `password_classes`,
  `common_password`, `context_password` or `breached_password`, each explained in the UI. The
  sign-up, reset and account pages show the policy next to the field.
- Existing passwords keep working when the policy changes: it applies when one is set.

### Wrong passwords

With `wrong_password.notify_user`, a wrong password for an account emails its owner:
someone tried to sign in with a wrong password, from which network (the client's IP
address), with a link to reset the password (when password sign-in and email are set up).
It covers the sign-in page, a directory's (LDAP) sign-in, the password asked for when an
emailed link is opened without a session, and the current password when changing it on the
account page. Wrong second-factor and emailed codes have their own email (someone has the
password), as before.

- At most one email per account per `notify_every`, however many wrong passwords there
  are, so whoever is guessing can't use it to fill the owner's inbox. The emails are
  security mail and count against its [limits](security.md#email-limits).
- A wrong password that locks the account ([`lockout`](#account-lockout)) or reaches the
  day's alert level sends that email instead, not both.
- Nothing is sent for an address without an account, or for a locked account (whose
  password isn't checked). The tried password is never in the email.
- Each email is audited as `wrong_password_notified`.

### Text message notices

`passwords.wrong_password.notify_sms` and `lockout.notify_sms` send the same notices by text
message too, to the account's verified phone number (the one confirmed on the account page),
through [`sms`](#sms). Each can be on without its email.

- They need `sms.provider` `twilio` or `webhook`: Twilio Verify sends only its own codes.
  `lockout.notify_sms` needs the lockout (`lockout.max_failures`).
- They go as often as the emails: a wrong-password text at most once per `notify_every`, a
  lock text once per lock. A failure that locks the account sends the lock text, not both.
- They count toward the same limits as codes (the number's hourly and daily limits, the
  account's, and the realm's `daily_cap`), so a guesser can't run up the bill. One over a
  limit is dropped and audited as `sms_dropped`.
- Nothing goes to a number that isn't verified, or outside `allowed_prefixes`. The text
  holds no link, and never the tried password.
- They are sent in the background, so a wrong password is answered as fast with a number as
  without one. Each is audited as `sms_sent` or `sms_failed`, with `purpose`
  `wrong_password` or `locked_out`.

It is off by default because the owner's own typo is a wrong password too: turn it on where
users would rather hear of every attempt.

## Account lockout

```yaml
lockout:
  max_failures: 0              # default 0: off. At least 3 when set
  window: 15m                  # count failures this long from the first; default 15m
  duration: 15m                # lock this long; default 15m, at most 24h
  notify_user: true            # default true: email the owner when the account locks
  notify_sms: false            # default false: also text the owner's verified phone number
```

To email the owner at the first wrong password, long before a lock, see
[`passwords.wrong_password`](#wrong-passwords).

After `max_failures` wrong passwords and second-factor codes together within `window`, from
anywhere, password and code sign-in for the account is locked for `duration`. Passkeys and
linked providers still work. A locked account answers exactly like a wrong password, so the
lock doesn't reveal that the account exists. Failures are counted in the database, so every
instance sees the same lock. The owner's reset link ends the lock early; so do
`gatehouse users unlock ID` and `POST /admin/api/v1/users/{id}/unlock`. Every lock is audited
(`account_locked_out`, and `account_unlocked`).

A lockout lets anyone who knows an address lock its owner out, again and again: that's why
it is off by default and always temporary. The per-network throttle (`local.max_failed_logins`)
already stops guessing without that risk, and a [captcha](#captcha) with
`mode: after_failures` slows automated guessing without locking anyone out. Prefer those;
use `lockout` where a policy demands one. See [Security](security.md#lockout).

## Captcha

```yaml
captcha:
  provider: turnstile          # turnstile (Cloudflare) | recaptcha_v2 | recaptcha_v3 (Google)
  site_key: 0x4AAAAAAA...      # public: the browser renders the widget with it
  secret_key: ${CAPTCHA_SECRET} # or secret_file; never sent to the browser
  on: [signup, password_login, password_forgot, device_code, email_code] # default: all five
  mode: always                 # always (default) | after_failures
  failures: 3                  # after_failures: failures before a captcha is asked for
  failure_window: 1h           # ... counted over this window; default 1h
  min_score: 0.5               # recaptcha_v3 only: lowest score accepted; default 0.5
  invisible: false             # recaptcha_v2 only: the invisible widget instead of the checkbox
  recaptcha_net: false         # reCAPTCHA through www.recaptcha.net instead of www.google.com
  hostnames: [auth.example.com] # where the captcha must have been solved; default: the issuer's host
  timeout: 5s                  # the verification call; default 5s
```

- **Flows** (`on`): `signup`, `password_login`, `password_forgot` (reset requests) and
  `device_code` (entering a device's code).
- **`mode: after_failures`** asks for a captcha only once a network (an IPv4 address or IPv6
  /64) has had `failures` failures within `failure_window`: wrong passwords (also counted per
  email address, whether or not it has an account, so needing a captcha reveals nothing) and
  wrong device codes; for sign-ups and reset requests every request counts. The counts are in
  [Redis](#redis) when configured, so several instances count together. The UI shows the
  widget as soon as the server answers `captcha_required`.
- **Verification** is done by Gatehouse with the provider's siteverify API, with the secret
  key: the answer must be successful, solved on one of `hostnames`, not older than 10
  minutes, and for Turnstile and reCAPTCHA v3 for the flow's action. A Turnstile token is
  also bound to the sign-in it was solved for (`cdata`), and v3 needs `min_score`. Each token
  is accepted once (remembered in Redis when configured). Verification fails closed: without
  a token the answer is `403 captcha_required`, a bad one `403 captcha_failed`, and a
  provider that can't be reached `503 captcha_unavailable`.
- **The page**: the provider's script loads only on the pages that may show a widget (sign-in,
  sign-up, forgot password, device code), and only when one is needed. Those pages' CSP adds
  exactly the provider's origins to `script-src`, `frame-src` and `connect-src`
  (`https://challenges.cloudflare.com` for Turnstile;
  `https://www.google.com/recaptcha/` or `https://www.recaptcha.net/recaptcha/`,
  `https://www.gstatic.com/recaptcha/` and `https://recaptcha.google.com/recaptcha/` for
  reCAPTCHA). Everything else stays as strict as on every other page, with no inline code:
  the widget is rendered through the provider's JavaScript API. It follows the browser's
  light or dark setting.
- With [realms](#realms), a realm can set its own `captcha` (or override parts of the
  top-level one).
- The server needs outbound access to the provider's siteverify endpoint
  (`challenges.cloudflare.com`, or `www.google.com` / `www.recaptcha.net`).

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

## MFA policy and terms

```yaml
mfa:
  required_for: {domains: [example.com]} # an access rule; default nobody
terms:
  version: "2026-01"           # letters, digits, . _ -; a new version asks everyone again
  url: https://example.com/terms
  required: true
```

- `mfa.required_for` uses the [access rule](#roles-and-access-rules) syntax. Users it
  names without a second factor are asked to set one up after signing in (the
  `configure_mfa` [required action](accounts.md#required-actions)).
- With `terms.required`, users accept the current `version` once, at their next sign-in.
  The page links to `url`. Each realm can have its own.

## ACR levels and step-up

Authentication context classes (OpenID Connect `acr`) are off unless levels are listed.

```yaml
acr:
  levels:                      # weakest first
    - {value: "urn:example:acr:basic"}            # any sign-in
    - {value: "urn:example:acr:mfa", amr: [mfa]}  # a second factor (or a passkey)
    - {value: "urn:example:acr:hwk", amr: [hwk]}  # a passkey
clients:
  - client_id: payments
    require_acr: "urn:example:acr:mfa"   # every sign-in to this client
resources:
  - url: https://api.example.com/payments
    require_acr: "urn:example:acr:mfa"   # every sign-in for tokens for it
```

- A level is reached when the sign-in's `amr` has every method in its `amr` list, or a
  stronger level is reached. Tokens (ID and access, refreshed ones too) carry the strongest
  level reached as `acr`. Discovery lists `acr_values_supported`, says
  `claims_parameter_supported: true`, and adds `acr` to `claims_supported`.
- Apps ask with `acr_values` (voluntary, in order of preference) or the `claims` parameter
  (`{"id_token": {"acr": {"essential": true, "values": [...]}}}`; only `acr` is read), also
  inside [request objects](#authorization-request-hardening). The first level asked for
  that the session reached, or can reach with a second step, is used. A voluntary request
  out of reach goes on with what the sign-in reached; an essential one, or `require_acr`,
  fails with `unmet_authentication_requirements`.
- **Step-up.** When the session is short of the level and the user has a factor that
  reaches it, the sign-in page asks for that second step only, not the password again. The
  new session has the combined `amr` and a new `auth_time`. With `prompt=none` the app gets
  `interaction_required`. When only a factor the user hasn't set up yet would reach a level
  that must be reached, they set one up first (the `configure_mfa`
  [required action](accounts.md#required-actions)).
- `max_age` works as before: an older session signs in again.
- There is no "remember this device" to skip the second step. It would be a long-lived
  bearer cookie that stands in for a factor, so a copied cookie would pass for MFA, and
  `amr` and `acr` would claim a second factor the sign-in didn't use. Use longer sessions
  (`tokens.session_max_ttl`) instead.
- Resource servers check `acr` and `auth_time` and answer RFC 9470's
  `insufficient_user_authentication`; the Go [`verifier`](resource-servers.md#step-up) does both.

## SMS

Codes by text message: a second factor, and the check that a number people add on the
account page is theirs. With `notify_sms`, the wrong-password and lockout notices go by text
message too ([text message notices](#text-message-notices)). Off unless `provider` is set. NIST SP 800-63B calls SMS a
*restricted* authenticator (SIM swaps, number porting, interception), so prefer TOTP or
passkeys; see [Security](security.md#text-messages).

```yaml
sms:
  provider: twilio             # twilio_verify | twilio | webhook
  allowed_prefixes: ["+1", "+44"] # required: E.164 prefixes (country codes or longer)
  blocked_prefixes: ["+1900"]  # refused even under an allowed prefix
  second_factor: true          # default true; false only verifies numbers
  code_ttl: 5m                 # default 5m, 1m to 15m
  code_length: 6               # default 6, 6 to 8 (twilio_verify makes its own)
  timeout: 10s                 # one call to the provider; default 10s
  limits:
    per_number_per_hour: 3     # default 3
    per_number_per_day: 10     # default 10
    per_account_per_day: 10    # default 10
    per_network_per_hour: 10   # default 10
    daily_cap: 500             # the realm's messages per day, all numbers; default 500
  twilio:
    account_sid: AC0123...     # twilio and twilio_verify
    api_key_sid: SK0123...     # recommended: an API key, not the account's auth token; or api_key_sid_file
    api_key_secret_file: /run/secrets/twilio-sms # or api_key_secret: ${TWILIO_SMS_API_SECRET}
    # auth_token_file: /run/secrets/twilio # the auth token instead of a key (not both)
    from: "+14155550199"       # twilio: from or messaging_service_sid
    # messaging_service_sid: MG0123...
    # verify_service_sid: VA0123...   # twilio_verify
  # webhook:
  #   url: https://sms-gateway.internal/send
  #   secret_file: /run/secrets/sms-webhook # at least 32 characters
```

- `twilio_verify`: Twilio Verify makes, sends and checks the code (and picks the message
  and its language). Gatehouse still binds the code to the sign-in and counts guesses.
- `twilio`: Gatehouse makes the code and sends its own localized message through
  Programmable Messaging.
- `webhook`: Gatehouse POSTs `{"to", "message", "code", "locale"}` as JSON to `url`, with a
  `Gatehouse-Signature: t=<unix time>,v1=<hex>` header, where `v1` is HMAC-SHA256 of
  `<t>.<body>` under the secret. Check the signature and reject old `t` values. Any 2xx
  answer is success. The URL must be https (http only to localhost).
- Sign in to Twilio with an API key (`api_key_sid` and `api_key_secret`) rather than the
  account's auth token, which can do anything on the account. A restricted key with only
  the Messaging (and, for `twilio_verify`, Verify) permissions keeps a leak to sending texts,
  and revoking it touches no other app. `account_sid` is still needed: it is part of the
  request URL. Set a key or `auth_token`, not both.
- Every limit applies before a message is sent, and a message refused by one counts against
  none. With [Redis](#redis) they are shared by every instance, otherwise per instance.
- People add a number on the account page (a recent sign-in is needed). It is saved once
  the texted code is typed back; until then the old number stays. Removing it, or an admin
  MFA reset, removes the second factor. `amr` gets `sms mfa`.

## Email

Gatehouse sends email through an SMTP server, through [Twilio SendGrid](#sendgrid)'s API, or
through the [Twilio Email API](#twilio-email). Configure one of `smtp`, `sendgrid` and
`twilio_email`; any of them turns email on.

### SMTP

```yaml
smtp:
  host: smtp.example.com       # setting host turns email on
  port: 587                    # default: 587 (starttls), 465 (tls), 25 (none)
  tls: starttls                # starttls | tls | none (a local relay only)
  username: gatehouse@example.com
  password: ${SMTP_PASSWORD}   # or password_file
  from: "Gatehouse <gatehouse@example.com>"
```

### SendGrid

```yaml
sendgrid:
  api_key: ${SENDGRID_API_KEY} # or api_key_file; a key with the Mail Send permission
  from: "Gatehouse <gatehouse@example.com>"   # a verified sender or authenticated domain
  region: global               # global (default, api.sendgrid.com) | eu (api.eu.sendgrid.com)
  timeout: 10s                 # one API call; default 10s, 1s to 1m
```

Mail goes out through SendGrid's v3 Mail Send API (`POST /v3/mail/send`), as plain text and
HTML like over SMTP. Gatehouse turns SendGrid's click, open and subscription tracking off
for every message: click tracking would send each reset and sign-in link through SendGrid's
redirector. The server needs outbound HTTPS to the region's API host.

- A message SendGrid refuses (`400`, `413`: a malformed or refused address) is given up at
  once, like a permanent SMTP refusal. A wrong key or unverified sender (`401`, `403`), a
  rate limit (`429`) or an outage (`5xx`) is retried like an SMTP outage, so fixing the key
  lets queued mail through.
- SendGrid's SMTP relay works with `smtp:` too: host `smtp.sendgrid.net`, username
  `apikey`, the API key as the password.
- The key is redacted in the console's settings view, like every secret.

### Twilio Email

```yaml
twilio_email:
  api_key_sid: SKxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx   # an API key SID, or the account SID (AC...); or api_key_sid_file
  api_key_secret: ${TWILIO_API_SECRET}               # or api_key_secret_file; the auth token with AC...
  from: "Gatehouse <gatehouse@example.com>"          # needs a display name; ASCII only
  timeout: 10s                                       # one API call; default 10s, 1s to 1m
```

Mail goes out through the Twilio Email API (`POST https://comms.twilio.com/v1/Emails`),
signed with HTTP Basic auth, as plain text and HTML. Use an API key made for Gatehouse rather than the
account SID and auth token: a restricted key needs only the `twilio/comms/emails/create`
permission, which is all a leak could then do. The `from` domain must be verified in the
Twilio Console. The server needs outbound HTTPS to `comms.twilio.com`.

- Twilio renders every subject and body as a Liquid template, and that can't be turned off.
  Gatehouse escapes each `{` before sending, so text that contains `{{ ... }}` or
  `{% ... %}` (a realm or organization name, say) arrives as written and is never run.
- A `400` or `413` (the message was refused) is given up at once. So is a `500`: Twilio's
  documentation says not to retry it, since the message may have been taken. Wrong
  credentials or an unverified sender (`401`, `403`), a rate limit (`429`) and an outage
  (`503`) are retried, so fixing them lets queued mail through.
- A `202` means Twilio queued the message; Gatehouse doesn't follow it further. Delivery
  results are in the Twilio Console.
- The API has no settings for open or click tracking. If your Twilio account rewrites links,
  turn that off there: reset and sign-in links are one-time links.
- The secret is redacted in the console's settings view, like every secret.

### What email is for

Email is used for verification, password reset, invites, email change, and notices (password
changed, email changed, account deleted). Without email, admins hand out links instead. See
[Accounts](accounts.md).

Mail goes through an outbox in the database: a request queues its message and returns, and
a worker in every running instance sends what is queued. So:

- **Nothing is lost** when Gatehouse restarts or the mail server is down for a while. A
  message the mail server didn't take is tried again after 30 seconds, then after a pause
  that doubles up to 15 minutes. It is given up (logged, and audited as `mail_failed`) once
  its link has expired, after a day for a message without a link, or at once if the mail
  server refuses the address for good (a 5xx reply, or SendGrid's `400`).
- **Mail to one address arrives in order**, so a link that replaced an earlier one never
  arrives first. A message to one address waits while an earlier one is retried.
- **Messages are encrypted** with `secret.key` while they wait, because they hold working
  links. Every instance needs the same `secret.key`, or it gives up the others' mail.
- **The CLI's `users invite` queues the invitation** for the running server to send.
- **A test message doesn't wait in the outbox**: `gatehouse mail test ADDRESS`, and **Send a
  test** on the console's Settings page, send now and show the provider's answer
  (`gatehouse sms test NUMBER` does the same for [text messages](#sms)).
- **With [realms](#realms)**, each realm's mail is sent with that realm's `smtp` or
  `sendgrid` settings,
  and one realm's queue never holds up another's.
- A message can, rarely, arrive twice: if an instance stops after the mail server took it
  but before it was marked sent (another instance sends it again after three minutes).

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

An access rule (`roles.<name>`, `resources[].access`, `clients[].access`, `groups[].members`)
matches a user if any of its parts match:

| Part | Matches |
|---|---|
| `emails: [a@example.com]` | the user's email, only if it is verified |
| `domains: [example.com]` | the domain of a **verified** email (subdomains don't match) |
| `subjects: [...]` | a Gatehouse user ID, or `<upstream id>:<sub>` for a provider sign-in the user currently has linked (for example `google:1098...`). A bare provider `sub` is refused at startup. |
| `groups: [eng]` | members of a [group](#groups), including members of its subgroups (not in `groups[].members`) |
| `any_user: true` | everyone who can sign in |

```yaml
roles:
  admin: {emails: [you@example.com], includes: [editor]}   # admins are editors too
  editor: {groups: [eng], includes: [viewer]}
  viewer: {domains: [example.com]}
  auditor: {}                       # no rule: granted only by assignment
```

Roles go into every access token as `roles`, and into ID tokens and userinfo when the
`roles` scope is granted. Disabled users can't sign in, get tokens or refresh them.

A user has a role when its rule matches them, when it is assigned to them (`gatehouse users
grant-role`, or the [admin API](admin.md#groups-roles-and-attributes)), or when a role they
have `includes` it. Composite roles nest; a cycle (`a` includes `b` includes `a`) or an
unknown role in `includes` is refused at startup. Role names are letters, digits and `_ . : -`.

### Client and resource roles

A client or a resource may have roles of its own, with the same rules, `includes` and
assignments:

```yaml
clients:
  - client_id: notes
    # ...
    roles:
      editor: {groups: [writers]}
      reader: {}
resources:
  - url: https://api.example.com/notes
    # ...
    roles:
      operator: {groups: [ops]}
```

They appear only in tokens for that audience, in `resource_access` (the shape Keycloak
uses):

```json
"roles": ["admin", "viewer"],
"resource_access": {"https://api.example.com/notes": {"roles": ["operator"]}}
```

An access token for a resource carries the resource's roles; one without a resource (its
`aud` is the client ID) carries the client's. ID tokens and userinfo carry the client's
roles with the `roles` scope. Realm roles stay in `roles`.

### Groups

Groups collect users so rules and roles can name them. They come from the config, or are
kept in the database and managed with the [admin API](admin.md#groups-roles-and-attributes)
and `gatehouse groups`:

```yaml
groups:
  - name: staff
    description: Everyone at Example
    members: {domains: [example.com]}   # a rule: who is in it (no groups: here)
  - name: contractors
    parent: staff                        # optional; members of contractors are in staff too
    members: {emails: [pat@partner.example]}
```

- Names are unique in a realm, configured or not: `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`.
- A group has at most one parent. A configured group's parent is a configured group, a
  database group's a database group. Cycles are refused, and groups nest at most 8 deep.
- A user is in a group when they are a member (by its `members` rule, or added in the
  database), and then in all of its ancestors too.
- A database group with children can't be deleted; a configured group's members can't be
  edited at run time.

A client that wants the groups in its tokens sets `groups_claim` and asks for the `groups`
scope:

```yaml
clients:
  - client_id: notes
    groups_claim: names     # names: every group the user is in, inherited ones too, sorted
                            # paths: the groups the user is a member of, as /parent/child
```

The claim is `groups`, in the ID token, the access token and userinfo. Other clients can't
ask for the scope.

## Custom user attributes

Attributes are typed values per user, defined in the config:

```yaml
attributes:
  - name: department            # lowercase letters, digits and _
    label: Department           # what the account page and sign-up form show; default the name
    description: As in the staff directory
    type: string                # string (default), bool, int or string_list
    user_editable: true         # users change it on the account page
    required_at_signup: true    # the sign-up form asks for it (needs user_editable)
    pattern: "[a-z]+"           # strings and list items must match in full (RE2 syntax)
    max_length: 64              # per string or item; default 256, at most 4096
  - name: cost_center
    type: int                   # set by admins only (admin API, `gatehouse users set-attribute`)
  - name: projects
    type: string_list
    max_items: 10               # default 20, at most 100
```

Values are checked against the definition wherever they are set: strings are trimmed and
may not hold control characters, lists drop empty and repeated items, and an empty value
removes the attribute. Attributes reach tokens only through [claim mappers](#claim-mappers).
An attribute removed from the config keeps its stored values but is no longer shown or
issued.

## Claim mappers

A client (or a resource) adds claims to its tokens with `claims`:

```yaml
clients:
  - client_id: notes
    # ...
    scopes: [hr]
    claims:
      - {claim: department, attribute: department}           # a user attribute
      - {claim: teams, groups: paths}                        # groups: names or paths
      - {claim: hd, upstream_claim: hd, upstream: google}    # a claim the provider sent
      - {claim: tier, value: gold, tokens: [access_token]}   # a constant
      - {claim: cost_center, attribute: cost_center, scope: hr}   # only with the hr scope
resources:
  - url: https://api.example.com/notes
    claims:
      - {claim: department, attribute: department}           # in its access tokens
```

- Each mapper sets exactly one of `attribute`, `groups`, `upstream_claim` or `value` (a
  string, number, boolean or list of strings).
- `tokens` picks where the claim goes: `id_token`, `access_token`, `userinfo`. A client's
  mappers default to all three; a resource's claims go in its access tokens only. An access
  token for a resource carries the resource's mapped claims, not the client's.
- `scope` adds the claim only when that scope is granted. List the scope in the client's
  `scopes` (or the resource's) so it can be requested.
- A claim with no value (an attribute the user doesn't have) is left out.
- `upstream_claim` reads the claims of the user's latest sign-in through `upstream` (or any
  upstream when it's left out): the ID token's claims, or the userinfo document of a plain
  OAuth 2.0 provider. Only the claims some mapper names are kept, with the linked sign-in.
- Claims Gatehouse sets itself can't be mapped: `iss sub aud exp iat nbf jti cnf act
  may_act client_id scope azp nonce at_hash c_hash s_hash auth_time sid amr acr typ
  grant_id events email email_verified name picture locale roles groups resource_access
  org_id org_name org_slug org_roles _claim_names _claim_sources` (in any letter case).

Mapped claims are not in introspection responses.

## SAML

Gatehouse is a SAML 2.0 identity provider for the service providers listed in
`saml_service_providers`, once `saml.idp.enabled` is set:

```yaml
saml:
  idp:
    enabled: true
saml_service_providers:
  - entity_id: https://wiki.example.com/saml/metadata
    metadata_url: https://wiki.example.com/saml/metadata
    acs_urls: [https://wiki.example.com/saml/acs]
    access: {groups: [staff]}
```

Every key (signing keys, NameID formats, attributes, encryption, signed requests,
IdP-initiated sign-in, logout) is described in [SAML](saml.md#gatehouse-as-an-identity-provider).
With `realms`, `saml` and `saml_service_providers` are set in each realm, not at the top level.

## Organizations

```yaml
organizations:
  enabled: true
  roles: [billing, support]        # custom organization roles, besides owner, admin and member
clients:
  - client_id: dashboard
    # ...
    organization: required         # or optional
```

Organizations are business customers in a realm: each has members with organization
roles, invitations, email domains and optionally a provider its members sign in with. See
[Organizations](organizations.md).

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

A resource server that wants to ask Gatehouse about tokens ([introspection](resource-servers.md#introspection))
gets credentials of its own:

```yaml
resources:
  - url: https://api.example.com/notes
    # ...
    introspection:
      client_id: notes-api          # what it sends as the Basic user name (or client_id)
      secret_hash: sha256:...       # from `gatehouse secret`; or secret_file
```

The `client_id` must not be a client's ID. With these, the resource server sees the access
tokens issued for its URL, and nothing else.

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
    roles: {editor: {groups: [writers]}}   # its own roles: see Client and resource roles
    groups_claim: names               # the groups scope: see Groups
    claims: [{claim: department, attribute: department}]   # see Claim mappers
    organization: optional            # see Organizations
    # in_app_sign_in: true            # your own native app asks for passwords itself: see In-app sign-in
    pkce: required                    # the default; optional for a confidential app that can't send PKCE: see PKCE
```

- Redirect URIs must be https, http on a loopback address, or a reverse-domain custom
  scheme (`com.example.app:/cb`). They can't contain wildcards or fragments.
- `client_id` can't be a URL, because URL client IDs are metadata documents.
- A configured client may leave out `resource`. Its access token's `aud` is then its own
  `client_id`.

- `in_app_sign_in: true` lets one of your own native apps sign people in on its own screens,
  without a browser. Read [In-app sign-in](in-app-sign-in.md) first: it trusts the app with
  people's passwords.

### Client authentication

| Key | |
|---|---|
| `token_endpoint_auth_method` | `none`, `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`. Default: from what is set. A secret allows `client_secret_basic` and `client_secret_post` (unless one is named here), `jwks`/`jwks_uri` means `private_key_jwt`, a `tls_client_auth_*` key means `tls_client_auth`, and nothing means `none` (a public client). `client_secret_jwt` is not supported. |
| `jwks` | The client's public keys, inline (a JWK Set, JSON or YAML). For `private_key_jwt` and `self_signed_tls_client_auth`. Private and symmetric keys, and RSA keys under 2048 bits, are refused. |
| `jwks_uri` | Or an https URL where the client publishes them. Fetched with the same protections as metadata documents (no redirects, 64 KiB, 5 s, public addresses only) and cached for its `max-age`, between 5 minutes and an hour. An assertion with an unknown `kid` fetches it again, at most every 30 seconds. |
| `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `_san_uri`, `_san_ip`, `_san_email` | For `tls_client_auth`: exactly one, the identity its certificate must carry. A subject DN matches in either order (`CN=worker,O=Example` or `O=Example,CN=worker`), attribute names in any case. |
| `tls_client_certificate_bound_access_tokens` | `true` binds the client's access tokens to the certificate it presents at the token endpoint (RFC 8705 §3, `cnf.x5t#S256`). Every token request must then carry a certificate. Needs a confidential client and [mTLS](#mtls-client-certificates). |

With `private_key_jwt`, the client sends `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
and `client_assertion`, a JWT it signs with one of its keys (any asymmetric algorithm):

- `iss` and `sub` are its `client_id`.
- `aud` is the issuer (preferred, as RFC 7523bis and FAPI 2.0 ask), or the URL of the
  token endpoint or of the endpoint called. Every value of an `aud` list must be one of these.
- `exp` is at most 5 minutes away, and `jti` is unique: each assertion is accepted once.
- `typ`, if set, is `JWT` or `client-authentication+jwt`.

Every endpoint that authenticates clients (`/token`, `/revoke`, `/introspect`) takes every
method.

### PKCE

Every authorization request must carry a PKCE challenge (`code_challenge` with
`code_challenge_method=S256`), from confidential clients too, and the token request the
matching `code_verifier`. Some apps' built-in OpenID Connect sign-in never sends one (Gitea
and Portainer, for example). For such an app, if it is confidential, PKCE can be made
optional:

```yaml
clients:
  - client_id: gitea
    name: Gitea
    secret_hash: sha256:...
    redirect_uris: [https://git.example.com/user/oauth2/gatehouse/callback]
    access: {any_user: true}
    pkce: optional                    # default required
```

| `pkce` | |
|---|---|
| `required` | The default. An authorization request without a challenge is refused (`invalid_request`). |
| `optional` | A request may leave out `code_challenge` and `code_challenge_method`. The code is then bound to the client by its authentication at the token endpoint, and a token request that sends a `code_verifier` for it is refused (a PKCE downgrade, RFC 9700 §2.1.1). A request that does send a challenge is checked as usual: only `S256`, and the token request needs the matching verifier. |

- `optional` is only for confidential clients (a secret, keys or a certificate) with the
  `authorization_code` grant. A public client has nothing but PKCE to bind the code to it,
  so `optional` on one is refused when the config is checked.
- Prefer `required` whenever the app supports PKCE: it also protects a code that leaks
  before it is redeemed. With `optional`, have the app send a `nonce`, which binds its ID
  token to the browser's sign-in.
- Metadata-document and registered clients always need PKCE. Discovery advertises
  `code_challenge_methods_supported: ["S256"]` either way.

### Service clients (client credentials)

A service that calls an API as itself, with no user, uses the client credentials grant:

```yaml
clients:
  - client_id: billing-worker
    grant_types: [client_credentials]
    jwks_uri: https://worker.example.com/.well-known/jwks.json   # or secret_hash, or a certificate
    scopes: [billing:read]                       # what it may get
    resources: [https://api.example.com/billing] # where it may get it
```

- `grant_types` lists `authorization_code`, `refresh_token`, `client_credentials`,
  `urn:ietf:params:oauth:grant-type:token-exchange` ([token exchange](#token-exchange)) and
  `urn:ietf:params:oauth:grant-type:device_code` ([devices](#devices-device-authorization))
  and `urn:openid:params:grant-type:ciba` ([CIBA](#ciba-sign-in-requests)).
  The default is `[authorization_code, refresh_token]`. Without `refresh_token`, no refresh
  token is issued. A client without `authorization_code` needs no `redirect_uris`, and one
  without `authorization_code`, the device grant or CIBA needs no `access` and can't sign
  anyone in.
- Only confidential clients may use `client_credentials`, and they must list `resources`.
- The request names a `resource` from that list (or none, when the list has one). The token
  gets the client's `scopes` that the resource also has, or the subset it asks for. OIDC
  scopes (`openid` and the rest) are refused.
- The access token's `sub` and `client_id` are the client's ID, and it has no `grant_id`,
  `auth_time`, refresh token or ID token. Revoking it (`/revoke`) is remembered until it
  expires, so introspection reports it inactive. Each token is audited (`client_token_issued`).

### Token exchange

A service that receives a user's token (an API behind a gateway, say) can exchange it
(RFC 8693) for a token for another API it calls on the user's behalf. Nothing may be
exchanged unless the exchanging client's `token_exchange` policy says so:

```yaml
clients:
  - client_id: orders-api
    secret_hash: sha256:...            # confidential clients only
    grant_types: [client_credentials, urn:ietf:params:oauth:grant-type:token-exchange]
    scopes: [billing:read]
    resources: [https://api.example.com/billing]
    token_exchange:
      from_clients: [web]              # whose users' tokens it may exchange
      resources: [https://api.example.com/billing]   # what the new tokens may be for
      impersonation: false             # the default: an actor_token is required
```

The request is `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` with
`subject_token` and `subject_token_type`:

- `urn:ietf:params:oauth:token-type:access_token`: one of Gatehouse's access tokens for a
  user, issued to a client in `from_clients`. It is checked as introspection would: its grant
  live, its user enabled, its resource still configured.
- `urn:ietf:params:oauth:token-type:id_token`: a Gatehouse ID token whose audience is in
  `from_clients`. It stands for the grant of that sign-in, which must still be live.

**Delegation** (the default) needs `actor_token` with `actor_token_type`
`urn:ietf:params:oauth:token-type:access_token`: an active access token issued to the
exchanging client itself, typically its own client credentials token. The new token's `act`
claim names the actor (`{"sub": "orders-api"}`); exchanging a token that already has an
`act` nests the earlier one inside (`{"sub": "reports", "act": {"sub": "orders-api"}}`), up
to five deep. **Impersonation** (no `actor_token`, no `act` claim: the token looks like the
user's own) is refused unless `impersonation: true`.

- `resource` or `audience` (either; both name a resource's URL) picks the resource, which
  must be in `token_exchange.resources`. With one listed, it may be left out.
- The resource's access rule applies to the user, as it would at sign-in.
- The scopes are the resource's scopes that the exchanging client is configured with
  (`scopes`) or the subject token carries, plus `email`, `profile` and `roles` if the subject
  token has them; `scope` asks for a subset.
- The new token's `client_id` is the exchanging client, its `sub` the user and its
  `grant_id` the user's grant, so revoking that grant (or disabling the user) ends it. It
  expires no later than the subject token. The response has `issued_token_type`
  `urn:ietf:params:oauth:token-type:access_token` and never a refresh or ID token.
  `requested_token_type`, if sent, must be that type.
- Revoking an exchanged token at `/revoke` revokes that token only (introspection reports it
  inactive), not the user's grant with the other client.
- Each exchange is audited (`token_exchanged`, with the source client and actor), as is each
  refusal for policy (`token_exchange_denied`).

### Devices (device authorization)

A device without a browser, or a command-line tool, can sign a user in with the device
authorization grant (RFC 8628): it asks `POST <issuer>/device_authorization` for a code,
shows the user code and `verification_uri` (`<issuer>/device`), and polls `/token` while the
user enters the code on their phone or computer, signs in and approves.

```yaml
clients:
  - client_id: tv-app
    name: Living Room TV
    grant_types: [urn:ietf:params:oauth:grant-type:device_code, refresh_token]
    access: {domains: [example.com]}
    # public (no secret) or confidential, like any client; no redirect_uris needed
```

- The device authorization request takes `client_id` (and the client's credentials, if it
  has any), `scope` and one `resource`, checked as at `/authorize`.
- The response has `device_code`, `user_code` (eight letters from `BCDFGHJKLMNPQRSTVWXZ`,
  shown as `BCDF-GHJK`), `verification_uri`, `verification_uri_complete` (with the code
  filled in), `expires_in` (`tokens.device_code_ttl`, default 10 minutes) and `interval`
  (5 seconds). Both codes are stored hashed.
- Polling `/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code` and
  `device_code` answers `authorization_pending`, `slow_down` (polled sooner than the
  interval, which then grows by 5 seconds), `access_denied`, `expired_token`, or the tokens:
  an ID token when `openid` was asked for, a refresh token if the client has
  `refresh_token`. A device code works once; using it again revokes what it gave.
- On the verification page the user enters the code (or, when it came filled in from
  `verification_uri_complete`, sees which client it is for and a warning, and clicks
  Continue), signs in as usual (provider, password, passkey, second factor), then sees the
  client, the account, the resource and scopes, and a warning to deny a code someone else
  sent them. The approval page is shown whatever the user approved before: approving it is
  what ties the device to the account. Approving saves no consent. The client's and
  resource's access rules apply.
- `first_party: true` skips the approval page: once the user has entered or confirmed the
  code and signed in (and the access rules admit them), the device is approved and the page
  says so. Set it only for your own apps, and only if your users won't be sent codes by
  others: the code-entry step is then the only check against a code someone else started
  (see [security](security.md)).
- Each network may enter 10 wrong codes a minute (IPv6 networks by /64, with wider limits
  for /56 and /48); then every code is refused from it until the minute is up. With
  [Redis](#redis) set up, the count is shared by every instance.
- Audited: `device_code_issued`, `device_approved` (with `approval: user`, or
  `first_party` when the page was skipped), `device_denied`, `grant_created`
  (with `via: device`), `device_code_reuse_detected`.

### Back-channel logout

A client can be told, server to server, when a user's sign-in ends (OpenID Connect
Back-Channel Logout 1.0), so it can end its own session even when the browser never comes
back to it:

```yaml
clients:
  - client_id: notes
    # ...
    backchannel_logout_uri: https://notes.example.com/backchannel-logout
    backchannel_logout_session_required: true   # every logout token names the session (sid)
```

- `backchannel_logout_uri` is https (http only on a loopback address), with no fragment or
  user info. It needs the `authorization_code` grant. Configured clients may use any host;
  metadata-document and registered clients set it in their metadata (below) and are sent
  logouts only at public addresses.
- Gatehouse remembers which clients each browser session gave ID tokens to. When the session
  ends (RP-initiated logout at `/logout`, signing out on the account page, revoking a session
  or every other session, a sign-in as someone else in the same browser, an admin disabling
  or deleting the account) each of those clients is sent a logout token with the session's
  `sid`, the same `sid` its ID tokens carried.
- When a user's grants end without one session ending (the user or an admin revokes the
  client's access, "sign out everywhere", refresh token reuse, an access policy that no longer
  admits the user, a disabled or deleted account), the client is sent a logout token with only
  `sub`. Clients with `backchannel_logout_session_required` are sent only logout tokens with a
  `sid`. A client revoking its own token at `/revoke` is not sent one.
- The logout token is a JWT (`typ` `logout+jwt`) signed like the client's ID tokens, with
  `iss`, `aud` (the `client_id`), `iat`, `exp` (2 minutes), `jti`, `sub` and/or `sid`, and the
  `events` claim `{"http://schemas.openid.net/event/backchannel-logout": {}}`. It is POSTed as
  the form parameter `logout_token`.
- Logouts are queued in the database and sent by every instance's worker in the background,
  so ending a session never waits for a client, and a restart loses nothing. A 2xx answer is
  delivered (`backchannel_logout_delivered`). A 4xx answer (other than 408 and 429) or a
  redirect is given up at once; anything else, a timeout (10 s) or an unreachable client is
  retried after 10 s, doubling up to 10 minutes, for up to a day
  (`backchannel_logout_failed` when it gives up).
- Discovery says `backchannel_logout_supported` and `backchannel_logout_session_supported`.
- To receive one, the client checks the signature against `<issuer>/jwks.json` (the `alg`
  must be the key's), `typ` `logout+jwt`, `iss`, `aud` (its `client_id`), `iat` and `exp`,
  the `events` claim, a `sub` or `sid`, and that there is no `nonce` (spec section 2.6). Then it
  ends its session with that `sid` (stored from the ID token at sign-in), or every session of
  `sub` when there is no `sid`. It answers 200, 400 for a bad token, and 5xx if ending the
  session failed so that Gatehouse retries. In Go, `verifier.VerifyLogout` and
  `verifier.LogoutHandler` do this (with `Audience` set to the `client_id`):
  [`examples/backchannel-logout-go`](../examples/backchannel-logout-go/main.go). In Python:
  [`examples/backchannel-logout-python/logout_token.py`](../examples/backchannel-logout-python/logout_token.py).
- Logout ends the grants of the session's sign-ins, as before; refresh tokens of
  `offline_access` grants still work after it.

### CIBA (sign-in requests)

A trusted backend, a call center or a till for example, can ask to sign a user in without a
browser redirect (OpenID Connect Client-Initiated Backchannel Authentication Core 1.0, poll
and ping modes). The user approves on their own account page.

```yaml
clients:
  - client_id: helpdesk
    secret_hash: sha256:...                    # confidential clients only
    grant_types: [urn:openid:params:grant-type:ciba, refresh_token]
    access: {domains: [example.com]}
    backchannel_token_delivery_mode: poll      # default; or ping:
    # backchannel_token_delivery_mode: ping
    # backchannel_client_notification_endpoint: https://helpdesk.example.com/ciba-ping
    # ciba_require_mfa: true                   # approve only from a sign-in with a second factor
    # ciba_require_recent_login: true          # approve only soon after signing in (account.reauth_window)
    # require_signed_request_object: true      # only as a signed request (below)
```

- Only configured, confidential clients may use it. Push mode is not supported, nor are
  `login_hint_token` and `user_code`.
- `POST <issuer>/bc-authorize` takes the client's credentials, `scope` (with `openid`),
  one `resource` (as at `/authorize`), exactly one of `login_hint` (the user's verified email
  address or Gatehouse ID) and `id_token_hint` (an ID token Gatehouse issued to the client),
  an optional `binding_message` (up to 64 printable characters, shown to the user) and
  `requested_expiry` (seconds; it can only shorten `tokens.ciba_request_ttl`, default 5
  minutes). In ping mode it also takes `client_notification_token`.
- Instead, the parameters may be sent as a `request` JWT signed with one of the client's keys
  (`iss` the `client_id`, `aud` the issuer, `exp`, `iat`, `nbf` and `jti` all required, `exp`
  at most 10 minutes away, each `jti` once); then only the client's credentials may be sent
  beside it. `require_signed_request_object` makes this the only way.
- The answer has `auth_req_id` (stored hashed), `expires_in` and `interval` (5 seconds).
  A login hint that names nobody, a disabled user, a user the client's access rules don't
  admit or one with 5 requests already waiting gets the same answer, and that request just
  expires: the client can't learn who has an account.
- The user is emailed a link (when email is set up) and sees the request under **Sign-in
  requests** on their account page: the client, the binding message, the scopes and the
  resource, with Approve and Deny. With `ciba_require_mfa`, approving needs a sign-in with a
  second factor; with `ciba_require_recent_login`, one within `account.reauth_window`. Otherwise the
  user is asked to sign in again first.
- Poll mode: the client polls `/token` with `grant_type=urn:openid:params:grant-type:ciba` and
  `auth_req_id`, and gets the same answers as the [device grant](#devices-device-authorization)
  (`authorization_pending`, `slow_down`, `access_denied`, `expired_token`, or the tokens: an
  ID token, and a refresh token with the `refresh_token` grant). An `auth_req_id` works once.
  A DPoP proof binds the tokens as at any token request.
- Ping mode: when the user decides, Gatehouse POSTs `{"auth_req_id": "..."}` to the client's
  `backchannel_client_notification_endpoint` with `Authorization: Bearer
  <client_notification_token>`, queued and retried like logout tokens until the request
  expires; the client then asks `/token` once. The notification token is stored encrypted.
- `/bc-authorize` is limited by `rate_limits.token`. Audited: `ciba_requested`,
  `ciba_approved`, `ciba_denied`, `ciba_ping_delivered`, `ciba_ping_failed`, `grant_created`
  (with `via: ciba`), `ciba_reuse_detected`.

### Authorization request hardening

Each of these is off unless set, per client:

| Key | |
|---|---|
| `require_pushed_authorization_requests` | `true` accepts the client's authorization requests only through the [PAR endpoint](#par-pushed-authorization-requests). |
| `require_signed_request_object` | `true` accepts them only as a request object (RFC 9101, the `request` parameter, at `/authorize` or `/par`) signed with one of the client's keys. Needs `jwks` or `jwks_uri`. |
| `dpop_bound_access_tokens` | `true` refuses token requests without a [DPoP proof](#dpop-proof-of-possession), so every access token of the client is bound to its key. |

Request objects are JWTs the client signs with a key from its `jwks` or `jwks_uri` (any
asymmetric algorithm; `typ` `oauth-authz-req+jwt`, `JWT` or none). `iss` is the `client_id`,
`aud` is the issuer, `exp` is at most 10 minutes away (and `nbf`, if set, at most 10 minutes
ago), and a `jti`, if set, is accepted once. The claims are the authorization request's
parameters (`response_type`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`,
`code_challenge_method`, `prompt`, `max_age`, `resource`, `response_mode`, `dpop_jkt`,
`acr_values`, and `claims` with [acr levels](#acr-levels-and-step-up)), and only they count:
parameters outside the request object are ignored, except `client_id`, which must match.
Encrypted request objects are not supported, nor `claims` without acr levels.
`request_uri` takes only URNs from the PAR endpoint; Gatehouse never fetches a request object
from a URL (discovery says `request_uri_parameter_supported: false`).

**Signed responses (JARM).** With `response_mode=jwt` (or `query.jwt`, the same thing for the
code flow), the authorization response is one query parameter, `response`: a JWT signed with
the client's `signing_alg` (default `signing.default`) holding `iss`, `aud` (the client),
`exp` (2 minutes), `state`, and `code` or `error` and `error_description`. Errors are signed
too, once the client and redirect URI are verified. `fragment.jwt` and `form_post.jwt` are
not supported (Gatehouse has neither fragment nor form_post responses). Without JARM, every
response carries `iss` (RFC 9207).

## PAR (pushed authorization requests)

A client can push its authorization request to `POST <issuer>/par` (RFC 9126) instead of
putting it in the browser's URL. It authenticates as at the token endpoint (a public client
sends just its `client_id`; PKCE is still required), sends the parameters it would send to
`/authorize` (or a `request` object), and gets
`{"request_uri": "urn:ietf:params:oauth:request_uri:...", "expires_in": 60}`. It then sends
the browser to `/authorize?client_id=...&request_uri=...`; other parameters there are
ignored. A `request_uri` works once, for its client only. Invalid pushed requests get a JSON
error at once, with no browser involved.

```yaml
par:
  required: false      # true: authorization requests only through /par, for every client of the realm
  request_uri_ttl: 60s # 5s to 10m
```

With `required: true`, discovery says `require_pushed_authorization_requests: true`. Like
most settings, both can be set per realm.

## DPoP (proof of possession)

A client that sends a `DPoP` header (RFC 9449) with a proof to the token endpoint gets an
access token bound to the proof's key (`cnf.jkt`, `token_type: DPoP`), for every grant:
authorization code, refresh, client credentials, token exchange and device code. It is used
with `Authorization: DPoP <token>` and a new proof each time, at userinfo and at resource
servers ([checks](resource-servers.md#dpop)). A public client's refresh tokens are bound to
the key of its first token request; a confidential client's aren't (its authentication
already binds them), and its refreshed tokens are bound to whatever key the refresh request
proves.

- The authorization request may carry `dpop_jkt` (the key's thumbprint), and a pushed request
  a proof: the code is then redeemed only with a proof from that key.
- Proofs must be `typ: dpop+jwt`, signed with an asymmetric algorithm by the public `jwk` in
  their header, with `htm` the method and `htu` the endpoint's URL under the issuer (scheme
  and host in any case, no query), an `iat` at most `proof_max_age` old, and a `jti` used once.
  The URL is always the one under the configured issuer, so behind a proxy the client uses
  the public URL.
- Discovery lists `dpop_signing_alg_values_supported`. Introspection reports `cnf.jkt`.
- Revocation needs no proof (RFC 9449 §5.8 leaves it out), and neither does a bound token
  given as a token exchange `subject_token`: the exchanging client is authenticated and
  allowed by its policy, and the new token is bound to the exchanging client's own proof,
  if it sends one.

```yaml
dpop:
  require_nonce: false # true: proofs must carry a nonce from the DPoP-Nonce header
  nonce_ttl: 5m
  proof_max_age: 5m
```

With `require_nonce`, a proof without a valid nonce gets `use_dpop_nonce` (400 at the token
endpoint, 401 at userinfo) and a `DPoP-Nonce` header to retry with; every response to a
request with a proof carries a fresh one. Nonces are the time sealed with `secret_key_file`,
so every instance sharing the key accepts them, and each realm accepts only its own.

## mTLS (client certificates)

Gatehouse speaks plain HTTP, so the TLS proxy in front asks for the client's certificate and
passes it on in a header. Gatehouse reads the header only on requests from `trusted_proxies`.

```yaml
trusted_proxies: [127.0.0.1]
mtls:
  client_cert_header: X-Client-Cert   # setting it turns client certificates on
  ca_file: client-ca.pem              # the CAs tls_client_auth certificates chain to
```

| Key | |
|---|---|
| `mtls.client_cert_header` | The header with the certificate: PEM, URL-encoded PEM (nginx `$ssl_client_escaped_cert`), base64 DER (Caddy `{http.request.tls.client.certificate_der_base64}`), RFC 9440 (`:base64:`) or Envoy's `X-Forwarded-Client-Cert` (`Cert="..."`, one hop). |
| `mtls.ca_file` | PEM CA certificates. `tls_client_auth` needs it: Gatehouse checks the chain itself (with the client-auth key usage), so the proxy can accept any certificate (`ssl_verify_client optional_no_ca`). |

**The proxy must replace the header**, and drop any copy the client sent, on every request,
including those without a certificate. Otherwise a client could claim any certificate. With
nginx:

```nginx
ssl_verify_client optional_no_ca;
proxy_set_header X-Client-Cert $ssl_client_escaped_cert;
```

`self_signed_tls_client_auth` clients register their certificate's public key in `jwks` or
`jwks_uri`. Discovery lists the certificate methods and `tls_client_certificate_bound_access_tokens`
only when `client_cert_header` is set. Gatehouse doesn't serve separate mTLS endpoint aliases.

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
- It contains no secret, and its `token_endpoint_auth_method` is `none`, or `private_key_jwt`
  with its keys in `jwks` or at a `jwks_uri` on the `client_id`'s own host.
- Its `grant_types`, if present, include `authorization_code`. Others Gatehouse doesn't
  support (Claude's lists `urn:ietf:params:oauth:grant-type:jwt-bearer`) are ignored: the
  client can only use `authorization_code` and `refresh_token`.
- `response_types`, if present, is `["code"]`.
- `id_token_signed_response_alg`, if present, is an enabled asymmetric algorithm.
- `backchannel_logout_uri`, if present, is https on the `client_id`'s own host and default
  port; `backchannel_logout_session_required` may go with it.

CIMD and DCR clients **must** send `resource`, so their tokens are always bound to an
audience.

## DCR (dynamic client registration)

| Key | Default | |
|---|---|---|
| `dcr.enabled` | `false` | Serves `POST <issuer>/register` (RFC 7591) and adds `registration_endpoint` to discovery. A registration's grant types other than `authorization_code` and `refresh_token` are dropped, and the response lists what was registered. One with neither is refused. |
| `dcr.redirect_hosts` | none | https redirect hosts allowed. With none, only loopback redirects can register. |
| `dcr.allow_loopback_redirects` | `true` | |
| `dcr.max_clients` | `50` | Clients that haven't completed an authorization yet are limited: 5 per network (IPv4 address or IPv6 /64), 10 per IPv6 /48, and half the table in all, so they can't crowd out clients in use. At a limit, a registration replaces the oldest such client that is more than 30 minutes old (the registrant network's own first). One younger than that, which may be mid-sign-in, is never replaced. These limits protect the database, not availability: someone with about 25 addresses can keep the unused half full. Clients unused for a day after registering, or idle for 90 days (or `refresh_absolute_ttl` if longer), are removed. Open registration can't be made safe against a patient attacker with many networks. Deployments that care should prefer client ID metadata documents. |

Registered clients may set `backchannel_logout_uri` (https, on a `dcr.redirect_hosts` host)
and `backchannel_logout_session_required`. They may also set `token_endpoint_auth_method` (`none`, `client_secret_basic`,
`client_secret_post` or `private_key_jwt` with an inline `jwks`; `jwks_uri` is refused, so
open registration can't make Gatehouse fetch URLs) and `id_token_signed_response_alg`.
Gatehouse stores their secrets hashed. Registered and metadata-document clients can't use
`client_credentials`.

## Tokens

| Key | Default |
|---|---|
| `tokens.access_ttl` | `10m` |
| `tokens.id_token_ttl` | `10m` |
| `tokens.refresh_sliding_ttl` | 14 days (`336h`). Must not exceed the absolute TTL. |
| `tokens.refresh_absolute_ttl` | 90 days (`2160h`) |
| `tokens.code_ttl` | `2m` |
| `tokens.device_code_ttl` | `10m`: how long a device code waits for the user |
| `tokens.ciba_request_ttl` | `5m`: how long a CIBA sign-in request waits for the user |
| `tokens.interaction_ttl` | `15m`: how long a sign-in or consent page stays usable |
| `tokens.session_idle_ttl` | `24h` |
| `tokens.session_max_ttl` | 14 days (`336h`) |

A refresh token is issued with every authorization code exchange, to clients with the
`refresh_token` grant (the default).

## UI

| Key | Default | |
|---|---|---|
| `ui.theme` | `default` | The default theme. |
| `ui.themes_dir` | none | Your theme folders. |
| `ui.dir` | none | Serve your own UI build instead of the embedded one. |

## Localization

The pages and emails are in one of the offered languages: the app's `ui_locales`, the
user's saved choice, the language picker's cookie, `Accept-Language`, then the default. See
[Localization](localization.md).

| Key | Default | |
|---|---|---|
| `i18n.default_locale` | `en` | The language when nothing else matches. Must be one of `i18n.locales`. |
| `i18n.locales` | every shipped language | The languages offered: `en`, `de`, `es`, `fr`, `pt-BR`, `ja`, `zh-Hans`, `ar`. Discovery lists them as `ui_locales_supported`. |
| `i18n.picker` | `true` | A language picker under the sign-in pages (when more than one language is offered). |

Tags are matched case-insensitively and stored in canonical form (`pt-br` is `pt-BR`). Each
realm may set its own.

## Rate limits

These limits are per client IP, per minute.

| Key | Default | Covers |
|---|---|---|
| `rate_limits.authorize` | 60 | `/authorize`, upstream login and callback, `/resume`, `/account` |
| `rate_limits.token` | 120 | `/token`, `/revoke`, `/introspect`, `/device_authorization`, `/bc-authorize`, `/attestation`, `/attestation-challenge` |
| `rate_limits.api` | 120 | the UI's JSON API, `/userinfo`, `/logout`, the admin API |
| `rate_limits.register` | 10 | `/register` |
| `rate_limits.login` | 20 | password, second factor, passkey sign-in, [in-app sign-in](in-app-sign-in.md) (every request), sign-up, email links, password change, device code entry |
| `rate_limits.scim` | 600 | the [SCIM](directory.md#scim-20-provisioning) endpoints |

## Redis

Optional. With several instances, Redis shares the request rate limits (and the limit on
wrong device codes), the hourly email quota and the "at most once" security notices, which otherwise each instance counts on its
own. One instance, and SQLite deployments, don't need it.

```yaml
redis:
  url: rediss://redis.internal:6380/0   # redis:// without TLS; /0 is the database number
  password: ${REDIS_PASSWORD}           # or password_file, or in the URL (percent-encoded)
  # key_prefix: "gatehouse:"            # every key starts with it
```

- **Redis 6 or later, or Valkey**, a single server or a managed one with one endpoint.
  Redis Cluster isn't supported. Nothing in it needs to be kept: a restarted, empty Redis
  only starts the counts afresh.
- **Counts are close, not exact.** Gatehouse uses plain Redis commands (`INCR`, `GET`,
  `SET NX`, no scripts) and counts each window as two fixed buckets, so a limit can let a
  few percent more or fewer through than in one instance's memory. Requests and mail that
  are refused don't count. The buckets go by each instance's clock: keep them in step
  (NTP), as tokens already need.
- **If Redis is down**, Gatehouse doesn't stop: each instance counts on its own again (and
  logs a warning at most once a minute) until Redis answers. A call that fails or takes
  longer than 250ms leaves Redis alone for five seconds, so requests don't wait on it.
- **Keys hold no addresses.** A key is the prefix, the kind of count and an HMAC of what is
  counted (an IP address, an email address, an account) under a key derived from
  `secret.key`, so someone who can read Redis can't test guesses against them either.
- Guess counting, lockouts, sessions and queued mail stay in the database whether or not
  Redis is set up.

`gatehouse check-config` says whether the rate limits are in memory or in Redis.

## Webhooks

Per realm: send the realm's audited events (sign-ups, sign-ins, deletions, revocations,
changes) to HTTP endpoints, signed as [Standard Webhooks](https://www.standardwebhooks.com).
Off unless listed. See [Observability](observability.md#webhooks) for the messages, the
event types and how to verify them.

```yaml
webhooks:
  - id: crm
    url: https://hooks.example.com/gatehouse
    secret_file: secrets/webhook-crm     # whsec_..., from `gatehouse webhooks secret`
    events: [user.created, user.deleted, grant.revoked]   # or ["*"]
```

| Key | |
|---|---|
| `id` | Names the webhook (1-63 lowercase letters, digits, `-`, `_`); unique in the realm. |
| `url` | https (http for localhost only). No credentials or fragment. Redirects are not followed. |
| `secret`, `secret_file` | The signing secret: `whsec_` and the base64 of 24 to 64 random bytes. One of the two is required. |
| `previous_secret`, `previous_secret_file` | While rotating: deliveries carry a signature with each. |
| `events` | The [event types](observability.md#event-types) to send, or `["*"]`. Required. |
| `include_pii` | Default `false`. `true` adds the client's IP address and the user's email, name and state to each event. |
| `timeout` | Each attempt's timeout. Default `10s`, `1s` to `30s`. |
| `retry_for` | How long a failing delivery is retried, with exponential backoff (5s doubling to an hour). Default `24h`, `1m` to `168h`. |

## Metrics

Server-wide (top level). Off unless `listen` is set: Prometheus metrics at `/metrics`, and
`/healthz` and `/readyz`, on a listener of their own. See
[Observability](observability.md#metrics) for the metrics.

```yaml
metrics:
  listen: 127.0.0.1:9090     # keep it private: it has no authentication
```

`/readyz` is also served on the main port, under each issuer.

## Telemetry

Server-wide (top level). OpenTelemetry export over OTLP: metrics (the same ones as
`/metrics`) and traces. Off unless `otlp.endpoint` is set; traces also need
`traces.enabled`. See [Observability](observability.md#tracing) for what spans hold and
[what is never recorded](observability.md#what-is-never-recorded).

```yaml
telemetry:
  otlp:
    endpoint: https://otel.example.com:4318
    headers_file: secrets/otlp-headers
  traces: {enabled: true, sample_ratio: 0.1}
```

| Key | |
|---|---|
| `service_name` | The `service.name` resource attribute. Default `gatehouse`. |
| `resource_attributes` | More resource attributes, e.g. `deployment.environment.name: production`. Names are lowercase, with dots and underscores. |
| `otlp.endpoint` | The collector. For `http/protobuf`, its base URL (`https://host:4318`; `/v1/metrics` and `/v1/traces` are added), without credentials, query or fragment. For `grpc`, `host:port`. |
| `otlp.protocol` | `http/protobuf` (default) or `grpc`. |
| `otlp.headers` | Headers sent with every export (usually the collector's token; `${VAR}` works). |
| `otlp.headers_file` | More headers, one `Name: value` per line (`#` comments), kept out of the config. |
| `otlp.insecure` | Export without TLS (an `http://` endpoint, or plaintext gRPC). Only to a collector on localhost. Default `false`. |
| `otlp.timeout` | Each export's timeout. Default `10s`, `1s` to `1m`. |
| `metrics.enabled` | Push metrics over OTLP. Default `true` with an endpoint; `false` sends traces only. |
| `metrics.export_interval` | How often metrics are pushed. Default `60s`, at least `5s`. |
| `traces.enabled` | Record and export spans. Default `false`: nothing is instrumented. |
| `traces.sample_ratio` | The share of traces kept, `0` to `1`. Default `0.1`. A `traceparent` from outside is continued but sampled by this ratio, never by its own flag. |
| `traces.db_statements` | Add each database statement's SQL (placeholders, not values) to its span. Default `false`. |

## Admin

| Key | |
|---|---|
| `admin.token_hash` | `sha256:<hex>` of the admin bearer token, from `gatehouse secret`. |
| `admin.token_file` | Or the plaintext token, in a file. |
| `admin.runtime_config` | Where clients, resources and roles made in the console, the API and the CLI are kept ([how](admin.md#clients-resources-and-roles)). Not set (the default): new ones go in the config file, and ones already in the database are still used until `gatehouse config adopt` moves them. `true`: in the database. `false`: in the config file only, and the database's are ignored. |
| `admin.console.access` | An [access rule](#roles-and-access-rules): who gets the [admin console](admin.md#admin-console) at the admin level. |
| `admin.console.operators` | Who gets it at the operator level (support work). |
| `admin.console.viewers` | Who gets it read-only. |
| `admin.console.require_mfa` | Only sessions signed in with a second factor or a passkey. Default `true`. |
| `admin.console.reauth_window` | How recent a sign-in the console's sensitive changes need. Default `account.reauth_window`. |
| `admin.console.impersonation.access` | Who may [sign in as a user](admin.md#impersonation) (console users only). Impersonation is off without it. |
| `admin.console.impersonation.ttl` | How long it lasts: `1m` to `1h`, default `15m`. |
| `admin.console.impersonation.notify_user` | Email the user when it starts. Default `true`. |
| `admin.console.impersonation.allow_admins` | Allow impersonating users who have console access. Default `false`. |

Without a token, the admin API takes only console sessions; without a token or a console
rule, it is off. The CLI works regardless. With [realms](#realms), the top-level `admin` is
a token (and a console) for every realm's admin API, and a realm's own `admin` is a token
for that realm only; a realm's `admin.console` replaces the top-level one in that realm,
and `admin.runtime_config` is read from the realm, then the top level.

```yaml
admin:
  token_hash: ${GATEHOUSE_ADMIN_TOKEN_HASH}
  console:
    access: {emails: [you@example.com]}
    operators: {groups: [support]}
    viewers: {domains: [example.com]}
    impersonation:
      access: {groups: [support]}
      ttl: 15m
```

The console rules can't be `any_user`, and each needs at least one of `emails`,
`subjects`, `domains` or `groups`.
