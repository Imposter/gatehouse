# Gatehouse

Gatehouse is a small, self-hosted identity server: an OAuth 2.1 and OpenID Connect provider
that replaces Keycloak for a handful of apps and MCP servers. It is one static Go binary
(SQLite through `modernc.org/sqlite`, no CGO) with its React UI embedded.

- **Sign-in methods.** Upstream OpenID Connect providers (Google or any other issuer), local
  password accounts, and passkeys. TOTP and passkeys work as second factors.
- **A themeable UI** for login, sign-up, consent, password reset and the account page. The Go
  binary serves it.
- **MCP support.** Claude and Claude Code register through Client ID Metadata Documents
  (CIMD). Tokens are bound to one resource with RFC 8707 resource indicators: the resource
  URL becomes the access token's `aud`. A Go package and a Python example help resource
  servers verify tokens and serve RFC 9728 protected resource metadata.

## Contents

- [Security properties](#security-properties)
- [Quick start](#quick-start)
- [Configuration reference](#configuration-reference)
- [Signing algorithms](#signing-algorithms)
- [Accounts](#accounts)
- [Theming](#theming)
- [Connecting Claude](#connecting-claude)
- [Integrating a resource server](#integrating-a-resource-server)
- [Ordinary OIDC web apps](#ordinary-oidc-web-apps)
- [Admin](#admin)
- [Development](#development)

## Security properties

**Authorization requests**

- Only the authorization code flow, and PKCE with `S256` is required for every client,
  confidential ones too. `plain` is refused.
- Redirect URIs must match exactly. The one exception is a loopback `http` URI
  (`localhost`, `127.0.0.1`, `[::1]`), which matches on any port (RFC 8252 §7.3).
- Every authorization response carries `iss` (RFC 9207), and `state` when the client sent
  one.
- Until the client and redirect URI are verified, errors appear on Gatehouse's own error
  page and are never redirected.
- `request` and `request_uri` are refused, and so are repeated parameters.

**Tokens**

- Access tokens are JWTs with `typ: at+jwt` (RFC 9068). They live 10 minutes.
- Refresh tokens are opaque random strings, and only their SHA-256 hash is stored.
- A refresh token is rotated every time it is used. If a used one comes back, Gatehouse
  revokes the whole grant (the token family). A replayed authorization code revokes its
  grant the same way.
- Refresh tokens have a sliding lifetime (14 days unused) and an absolute one (90 days per
  grant).
- On every refresh, Gatehouse checks again that the user is enabled and that the access
  rules still allow them.
- Tokens are signed with asymmetric keys only. HS\* and `none` are never used.

**Browser**

- Consent is required unless the client is first party. The consent page, like every
  state-changing UI call, is protected against CSRF by a per-interaction or per-session
  token sent in a header, and by `Sec-Fetch-Site` and `Origin` checks.
- A login started in one browser can't be finished in another: interactions are bound to a
  browser cookie.
- An SSO session cookie (`gh_session`, HttpOnly, SameSite=Lax, Secure on https) lets people
  skip sign-in for later apps. A new sign-in always starts a new session. On https with the
  issuer at the root of its host, the cookies are named `__Host-gh_session` and
  `__Host-gh_browser`, so a sibling subdomain can't plant one. (Upgrading to this release
  signs everyone out once.)
- One strict Content-Security-Policy covers every page: `script-src 'self'; style-src 'self'`,
  no inline code, `frame-ancestors 'none'`. Other headers: HSTS on https,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.

**Operations**

- Rate limits apply per client IP, per minute, for each group of endpoints.
- An audit log records sign-ins, grants, refreshes, reuse detections and account changes.
  It is kept in SQLite and also written to stderr as JSON.
- Tokens, codes and secrets never appear in logs, and personal data never appears in URLs.
  Email links (verify, reset, invite, email change) carry their token in the URL `#fragment`,
  which browsers never send to servers or put in `Referer`.
- Passwords are hashed with Argon2id. A sign-in with an unknown email takes as long as one
  with a wrong password.
- TOTP secrets are encrypted at rest with `secret_key_file`.
- Client metadata documents are fetched only from allowlisted hosts, over https on port 443.
  The fetcher follows no redirects, caps size and time, and refuses non-public IP addresses
  in the dialer, so DNS rebinding can't get around the check.

## Quick start

### Binary

```sh
CGO_ENABLED=0 go build -o gatehouse ./cmd/gatehouse   # ui/dist is embedded; no Node needed
cp gatehouse.example.yaml gatehouse.yaml              # then edit it
./gatehouse secret                                    # admin token: keep the secret, put the hash in the config
./gatehouse check-config --config gatehouse.yaml
./gatehouse serve --config gatehouse.yaml             # `serve` is the default command
```

Every command reads `--config` (default `$GATEHOUSE_CONFIG`, else `./gatehouse.yaml`).
`check-config` parses and validates the config and exits. It doesn't open the database,
load keys or load themes. On first start, `serve` creates `data_dir`, the SQLite database,
one signing key per enabled algorithm and `secret.key`.

### Docker

```sh
docker compose up -d
```

`compose.yaml` builds the image (UI build, then a static binary, then distroless, running as
nonroot). The base images are pinned by digest, and the node and golang ones come from
Google's Docker Hub mirror (`mirror.gcr.io`); Dependabot proposes new digests weekly. It mounts `./gatehouse.yaml` read-only at `/etc/gatehouse/gatehouse.yaml` and keeps
data in the `gatehouse-data` volume at `/data`. The image sets `GATEHOUSE_DATA_DIR=/data`, which
is used when the config has no `data_dir` (leave it out for Docker). Put every `${VAR}` the
config uses in a `.env` file next to `compose.yaml`; compose passes it to the container. The
health check runs `gatehouse health`, which asks the running server's `/healthz`. To run admin commands, use
`docker compose exec gatehouse /gatehouse users list`.

### TLS and the reverse proxy

Gatehouse speaks plain HTTP. Put a TLS reverse proxy in front of it, and make `issuer` the
public https URL. Here is a Caddy example:

```
auth.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

List the proxy's address in `trusted_proxies`. Gatehouse then takes the client IP from
`X-Forwarded-For`, which matters for rate limits and the audit log: it uses the nearest
address that isn't a trusted proxy. Set it to `127.0.0.1` for a proxy on the same host. For
Docker, the default example uses `172.16.0.0/12`, which covers the bridge gateway. Without
the setting, every request appears to come from the proxy.

Health check: `GET <issuer>/healthz` returns `{"status":"ok"}`.

## Configuration reference

Configuration is one YAML file.

- `${NAME}` is replaced from the environment, and an unset variable is an error. The
  replacement also happens inside YAML comments, so don't write `${...}`-style names there.
- Unknown keys are an error.
- Relative paths are relative to the config file.
- Durations use Go syntax: `10m`, `24h`, `1h30m`. There is no `d` unit, so write 14 days as
  `336h`.
- Secrets can come from files (`client_secret_file`, `secret_file`, `password_file`,
  `token_file`), which suits Docker secrets.

[`gatehouse.example.yaml`](gatehouse.example.yaml) is a commented, working example.

### Issuer, listen, data

| Key | Default | |
|---|---|---|
| `issuer` | required | The public URL. https, or http for localhost only. It may have a path (`https://example.com/auth`). Every endpoint lives under it. |
| `listen` | `:8080` | |
| `data_dir` | `data` | Holds the database, the keys and `secret.key`. |
| `database` | `<data_dir>/gatehouse.db` | |
| `secret_key_file` | `<data_dir>/secret.key` | Encrypts TOTP secrets. Generated if missing. Back it up with the database. |
| `trusted_proxies` | none | CIDRs or addresses whose `X-Forwarded-For` is trusted. |

### Upstreams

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

### Local accounts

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

### Passkeys

```yaml
passkeys:
  enabled: true                # default true
  rp_id: auth.example.com      # default: the issuer's host; may be a parent domain of it
  rp_name: Gatehouse           # default "Gatehouse"; also used as the name in email subjects
```

`rp_id` must be a domain name. With an IP-address issuer such as `https://10.0.0.5`, set
`passkeys.enabled: false`. Use `localhost` for local testing. Passkeys are created as
discoverable credentials with user verification required.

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

Email is used for verification, password reset, invites, email change, and notices (password
changed, email changed, account deleted). Mail is sent in the background. Without SMTP,
admins hand out links instead; see [Accounts](#accounts).

### Account

```yaml
account:
  allow_delete: true           # default true: people may delete their own account
  allow_link: true             # default true: people may add upstream sign-ins to their account
  reauth_window: 10m           # default 10m: sensitive changes need a sign-in this recent
```

### Signing

```yaml
signing:
  default: ES256               # default ES256
  algorithms: [ES256, EdDSA, RS256]   # default: all ten
  keys_dir: data/keys          # default <data_dir>/keys
  previous_keys: ["ES256:data/keys/old-es256.pem"]
```

See [Signing algorithms](#signing-algorithms).

### Roles and access rules

An access rule (`roles.<name>`, `resources[].access`, `clients[].access`) matches a user if
any of its parts match:

| Part | Matches |
|---|---|
| `emails: [a@example.com]` | the user's email, only if it is verified |
| `domains: [example.com]` | the domain of a **verified** email; subdomains don't match |
| `subjects: [...]` | a Gatehouse user ID, or `<upstream id>:<sub>` for a provider sign-in the user currently has linked (for example `google:1098...`). A bare provider `sub` is refused at startup. |
| `any_user: true` | everyone who can sign in |

```yaml
roles:
  admin: {emails: [you@example.com]}       # access tokens get "roles": ["admin"]
```

Roles go into every access token as `roles`, and into ID tokens and userinfo when the
`roles` scope is granted. Disabled users can't sign in, get tokens or refresh them.

### Resources

```yaml
resources:
  - url: https://mcp.example.com/mcp   # becomes the access token's aud
    name: My MCP server
    scopes: [mcp:tools]                # scopes clients may request for it
    access: {domains: [example.com]}   # required
    signing_alg: RS256                 # optional; default signing.default
    theme: mine                        # optional
```

The URL must be https (http for localhost only), with no query or fragment. Gatehouse
lowercases the scheme and host and drops a trailing slash. Resource servers must check `aud`
against exactly this form. An authorization request names at most one resource. When it asks
for no scopes, it gets the resource's `scopes`.

### Clients

```yaml
clients:
  - client_id: cairn
    name: Cairn
    secret_hash: sha256:...           # from `gatehouse secret`; or secret_file; neither = public client
    redirect_uris: [https://cairn.example.com/auth/callback]
    post_logout_redirect_uris: [https://cairn.example.com/]
    access: {any_user: true}          # required
    first_party: true                 # skip consent (never for loopback redirect URIs)
    scopes: [cairn:admin]             # extra scopes besides openid profile email roles offline_access
    resources: [https://mcp.example.com/mcp]   # resources it may request; empty = any
    signing_alg: EdDSA                # its ID tokens, and its access tokens when no resource is requested
    theme: cairn
```

- Redirect URIs must be https, http on a loopback address, or a reverse-domain custom
  scheme (`com.example.app:/cb`). They can't contain wildcards or fragments.
- `client_id` can't be a URL, because URL client IDs are metadata documents.
- Client authentication can be `client_secret_basic`, `client_secret_post`, or `none` for a
  public client.
- A configured client may leave out `resource`. Its access token's `aud` is then its own
  `client_id`.

### CIMD (client metadata documents)

A `client_id` that is an `https://` URL is treated as a Client ID Metadata Document. This is
how Claude registers.

| Key | Default | |
|---|---|---|
| `cimd.enabled` | `true` | |
| `cimd.allowed_hosts` | `[claude.ai]` | Hosts whose documents Gatehouse will fetch. |
| `cimd.consent_skip_hosts` | `[claude.ai]` | Treated as first party, except with loopback redirects. |
| `cimd.redirect_hosts` | `[]` | Hosts redirect URIs may use besides the `client_id`'s own host. |
| `cimd.allow_loopback_redirects` | `true` | Loopback redirect URIs, which Claude Code uses. |
| `cimd.theme` | none | Theme for CIMD clients. |
| `cimd.max_bytes`, `timeout`, `cache_min`, `cache_max`, `negative_cache` | 16 KiB, 5s, 5m, 24h, 1m | Fetch limits and caching. The document's `Cache-Control max-age` is clamped to the range. |

A metadata document is accepted only if all of these hold:

- its `client_id` equals its URL, and it has a `client_name` and `redirect_uris`;
- it contains no secret, and its `token_endpoint_auth_method` is `none`;
- its grant types are `authorization_code` and optionally `refresh_token`;
- `response_types`, if present, is `["code"]`;
- `id_token_signed_response_alg`, if present, is an enabled asymmetric algorithm.

CIMD and DCR clients **must** send `resource`, so their tokens are always bound to an
audience.

### DCR (dynamic client registration)

| Key | Default | |
|---|---|---|
| `dcr.enabled` | `false` | Serves `POST <issuer>/register` (RFC 7591) and adds `registration_endpoint` to discovery. |
| `dcr.redirect_hosts` | `[claude.ai, claude.com]` | https redirect hosts allowed. |
| `dcr.allow_loopback_redirects` | `true` | |
| `dcr.max_clients` | `50` | Clients that haven't completed an authorization yet are limited: 5 per network (IPv4 address or IPv6 /64), 10 per IPv6 /48, and half the table in all, so they can't crowd out clients in use. At a limit, a registration replaces the oldest such client that is more than 30 minutes old (the registrant network's own first); one younger than that, which may be mid-sign-in, is never replaced. These limits protect the database, not availability: someone with about 25 addresses can keep the unused half full. Clients unused for a day after registering, or idle for 90 days (or `refresh_absolute_ttl` if longer), are removed. Open registration can't be made safe against a patient attacker with many networks; deployments that care should prefer client ID metadata documents. |

Registered clients may set `token_endpoint_auth_method` (`none`, `client_secret_basic` or
`client_secret_post`) and `id_token_signed_response_alg`. Gatehouse stores their secrets
hashed.

### Tokens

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

### UI

| Key | Default | |
|---|---|---|
| `ui.theme` | `default` | The default theme. |
| `ui.themes_dir` | none | Your theme folders. |
| `ui.dir` | none | Serve your own UI build instead of the embedded one. |

### Rate limits

These limits are per client IP, per minute.

| Key | Default | Covers |
|---|---|---|
| `rate_limits.authorize` | 60 | `/authorize`, upstream login and callback, `/resume`, `/account` |
| `rate_limits.token` | 120 | `/token`, `/revoke` |
| `rate_limits.api` | 120 | the UI's JSON API, `/userinfo`, `/logout`, the admin API |
| `rate_limits.register` | 10 | `/register` |
| `rate_limits.login` | 20 | password, second factor, passkey sign-in, sign-up, email links, password change |

### Admin

| Key | |
|---|---|
| `admin.token_hash` | `sha256:<hex>` of the admin bearer token, from `gatehouse secret`. |
| `admin.token_file` | Or the plaintext token, in a file. |

Without either, the admin API is off. The CLI works regardless.

## Signing algorithms

Gatehouse supports every asymmetric JOSE algorithm:

- ES256, ES384, ES512 (P-256, P-384, P-521)
- EdDSA (Ed25519)
- RS256, RS384, RS512
- PS256, PS384, PS512

RSA keys are generated at 3072 bits, and keys you supply must be at least 2048.

**ES256 is the default.** By default all ten are enabled. Each enabled algorithm has **its
own key file** in `signing.keys_dir`, named `es256.pem`, `eddsa.pem`, `rs256.pem`,
`ps384.pem` and so on, and generated (mode 0600) on first start. No key is ever used with
two algorithms. Every key is published in `<issuer>/jwks.json` with its `alg` and a `kid`
(its RFC 7638 thumbprint). To publish fewer keys, set `signing.algorithms`.

**Choosing per client or resource**

- A resource's `signing_alg` signs the access tokens issued for it.
- A client's `signing_alg` signs its ID tokens, and its access tokens when no resource is
  requested.
- CIMD and DCR clients can ask for their ID token algorithm with
  `id_token_signed_response_alg`.
- Anything not set uses `signing.default`.
- `id_token_signing_alg_values_supported` in discovery lists the enabled algorithms.

HS\* (shared secret) and `none` are never used, and Gatehouse's own verifier refuses them.

**Rotation.** Refresh tokens are opaque, so a key rotation doesn't affect them. To rotate a
key:

1. Move the current key file aside, for example
   `mv data/keys/es256.pem data/keys/es256-2026.pem`.
2. List it as `"ALG:path"` in `signing.previous_keys`:
   `previous_keys: ["ES256:data/keys/es256-2026.pem"]`. A bare path also works, with the
   algorithm inferred from the key, and RSA is taken to mean RS256.
3. Restart. Gatehouse generates a fresh `es256.pem`, or uses one you made with
   `gatehouse keygen ES256 data/keys/es256.pem`, which refuses to overwrite a file. The old
   public key stays in the JWKS.
4. Once tokens signed with the old key have expired (after `access_ttl` and `id_token_ttl`),
   remove it from `previous_keys`.

Resource servers that refetch the JWKS on an unknown `kid` need no change.

**A note on choosing.** ES256 and EdDSA give small tokens and fast signing. RSA isn't broken:
RS256 is fine and is the most widely supported. Use it (per resource) when a resource
server's JWT library can only verify RSA. None of these algorithms is quantum-safe.
Post-quantum JWS algorithms are not standardized yet, and Gatehouse doesn't offer one.

## Accounts

A user is identified by a stable, random Gatehouse user ID, which becomes `sub` in tokens.
Each user can have several ways to sign in: linked upstream identities, a password and
passkeys.

**Creating accounts**

- **Sign-up** (`local.signup: domains` or `open`) creates a password account. When SMTP is
  configured, a verification email goes out. If the address already has an account, the
  owner gets an email instead, so sign-up doesn't reveal which addresses have accounts.
- **Invites.** `gatehouse users invite EMAIL [NAME]`, or
  `POST /admin/api/v1/users {"email": ..., "name": ...}`, creates the account and returns a
  one-time set-password link, which is also emailed when SMTP is set. Opening the link and
  choosing a password verifies the email.
- **Forgot password** emails a reset link that works once, for `reset_ttl` (an hour by
  default). A reset signs out every session, revokes every app's grant, spends sign-in
  codes not yet redeemed and forgets remembered consents. If the address had never been
  confirmed, the reset also removes passkeys, authenticator apps and linked providers, since
  they may belong to someone else.
- **Confirming an email link** takes a click on the page by the account that asked.
  A new account's address takes its password. An email change takes the signed-in session
  or the password, and the page names the account that gets the new address. Opening the
  link alone, as a mail scanner does, confirms nothing, and the owner of an address can't
  be tricked into confirming it for a stranger's account.
- **Passkeys, authenticator apps and linked providers** can be added only once the
  account's address is confirmed (the account page can resend the confirmation email).
  Without SMTP no address can be confirmed, so the rule doesn't apply. Adding one emails
  the user.
- An account without a password (a provider sign-in) confirms an email-change link with its
  signed-in session, since the page names the account. For a confirmation link it signs in
  from the link first: a session already in the browser could have been put there by
  someone else. That sign-in asks the provider for a fresh sign-in too (`prompt=login`,
  `max_age=0`); if the provider's `auth_time` shows it didn't sign the person in within the
  last 10 minutes, the sign-in confirms nothing. Back on the page, which names the account
  by what its providers vouch for (each provider and the address it verified), the person
  confirms with a click.
- Email is limited per address and kind, an hour at a time: 10 reset links, 10 confirmation
  and invite links, 10 warnings (locks, alerts), 10 change notices (password, email or
  sign-in methods changed) and 2 unsolicited notices ("you already have an account"). So
  mail someone else can cause never uses up the owner's change notices, and every reset
  mail counted was a working link sent to the owner. A link is made only once its mail is
  allowed, so a refused request never replaces a link already sent.
  Mail a request causes (all but warnings and change notices) is also limited to 20 an hour per
  network, whatever the recipients; mail refused by one limit counts against none. Dropped
  mail is logged and audited (`mail_dropped`).
- That per-network budget is shared by everyone behind one address: an office or carrier
  NAT, or the whole deployment when its proxy is missing from `trusted_proxies`. Someone
  on the same address can use it up for an hour.
- **Changing the password** signs out other devices and does what a reset does to apps:
  grants revoked, pending codes spent, consents forgotten. Apps ask the user to sign in
  again. A sign-in that got past the old password and waits for its second step ends too.
- When `require_verified_email` is on, password sign-ups that were never usable are
  removed: never confirmed, never signed in, nothing attached (no session, grant, passkey
  or linked provider), and no invite still valid. Another link keeps it only while new (an
  hour, for someone confirming late), and never past 30 days beyond that age: links can be
  asked for again and again. That happens a day after
  `max(link_ttl, invite_ttl)`, so a pending invite is never removed.
- **Without SMTP**, admins hand out links. `gatehouse users reset-link ID` (or
  `POST /admin/api/v1/users/{id}/reset-link`) returns a one-time set-password link.

Put `--config` before positional arguments
(`gatehouse users invite --config gatehouse.yaml a@example.com Alice`), or set
`GATEHOUSE_CONFIG`.

**Lockout.** Guesses are counted before they are checked, so a burst of parallel requests
can't get past the limit. The lock starts when a request finds the limit already reached,
so every guess that counted was checked, and a right one among them never locks anything.
- After `max_failed_logins` wrong passwords from one network (an IPv4 address or an IPv6
  /64), password sign-in for that account is paused from that network for `lockout`. A
  stranger elsewhere can't lock the owner out.
- Ten times `max_failed_logins` across all networks pauses password sign-in from networks
  the owner hasn't signed in from in the last 90 days, and emails the owner. The owner's
  usual networks, passkeys and linked providers keep working. An account remembers its five
  most recent networks, and a password reset or change forgets them all.
- Second-factor codes have their own budget: `max_failed_logins` for the whole account per
  `lockout`, wherever the guesses come from, known networks included. Whoever is guessing
  already has the password, so when a budget runs out (one network's, or the account's),
  or a day's wrong codes reach the alert level, the owner is emailed to reset it, at most
  once per `lockout` period.
  Right passwords and codes don't count against the budget.
- Guess counts are forgotten after a quiet `lockout` period. Wrong guesses are also counted
  per day (a fixed 24 hours from the first): the first time a day the count reaches ten
  times `max_failed_logins` wrong passwords (or twice `max_failed_logins` wrong codes), the
  owner is emailed, without a lock.
- A paused account answers exactly like a wrong password, so the answer doesn't reveal
  which addresses have accounts.
- Behind a proxy, list it in `trusted_proxies`. Otherwise every client looks like the
  proxy, and the per-network pause becomes a pause for everyone.

Sign-in and registration rate limits apply per network. IPv6 clients also share limits
with their allocation: a /56 gets four times `rate_limits.login`, a /48 sixteen times. So
many addresses from one allocation don't multiply the allowance, and clients elsewhere
aren't affected. IPv4 addresses are limited one by one, because neighbouring IPv4 addresses
often belong to strangers (carrier NAT, campuses, cloud regions). IPv4-mapped and NAT64
(`64:ff9b::/96`) addresses count as the IPv4 address they carry.

Password hashing runs at most four at a time, and one network can hold at most two of the
slots. Loopback is exempt from the per-network cap, since it is a local proxy or the CLI. A
request waits up to 3 seconds for a slot, and only once its body has been read; then it
gets `429 rate_limited`. The slot is taken before a guess is counted, so a busy answer
never counts as a wrong password.

**Multi-factor authentication**

- **TOTP** works with any authenticator app. Each code works once. Setting it up shows a
  QR code and issues 10 recovery codes, each usable once, which can be regenerated.
- **Passkeys** sign in on their own, without a username (discoverable credentials), or act
  as the second factor after a password.
- MFA applies to **password** sign-ins. If a user has TOTP or a passkey, the password is
  followed by a second step.
- **Upstream** sign-ins rely on the provider's own MFA.

**The account page** (`<issuer>/account`) lets people manage:

- their profile name;
- their email. With SMTP, a change takes effect once the new address is confirmed, and the
  old address gets a notice. Without SMTP, it changes at once but stays unverified;
- their password: set, change (needs the current one) or remove;
- TOTP and recovery codes;
- passkeys;
- linked sign-ins. People can link another provider and unlink one. The last way to sign
  in can't be removed. Provider accounts are **never merged automatically by email**:
  signing in with a new provider creates a new user, unless it was linked from the account
  page;
- their sessions, including signing out other devices;
- connected apps, which are grants and can be revoked;
- account deletion, by typing `delete` or their email, when `allow_delete` is on.

Sensitive changes need a sign-in within `account.reauth_window`. Otherwise the page asks the
person to sign in again (`/account?reauth=1`). These include the email, removing the
password, TOTP, recovery codes, passkeys, linking and unlinking, and deletion. Changing a
password asks for the current one instead.

**`amr`.** ID tokens carry RFC 8176 method references:

| Sign-in | `amr` |
|---|---|
| upstream provider | `fed` |
| password | `pwd` |
| password + TOTP | `pwd otp mfa` |
| password + recovery code | `pwd mfa` |
| password + passkey | `pwd hwk mfa` |
| passkey alone | `hwk user mfa` |

## Theming

Themes are folders, and Gatehouse loads them at runtime. A theme folder
`<ui.themes_dir>/<name>/` holds a `theme.json`, plus any logo files and extra stylesheet it
names:

```json
{
  "name": "Cairn",
  "extends": "default",
  "logo": "logo.svg",
  "logo_dark": "logo-dark.svg",
  "favicon": "favicon.png",
  "tokens":      {"color-primary": "#0b7a5a", "radius": "6px"},
  "dark_tokens": {"color-primary": "#4fd1a5"},
  "strings":     {"login.title": "Sign in to Cairn", "app.name": "Cairn"},
  "css": "extra.css"
}
```

- **tokens** become CSS custom properties, `--gh-<name>`, in `<issuer>/theme/<name>/theme.css`.
  **dark_tokens** override them under `prefers-color-scheme: dark`. The built-in
  [`default` theme](internal/server/themes/default/theme.json) lists every token the UI uses
  (`color-primary`, `color-bg`, `radius`, `card-width`, `logo-height`, `font-family`, ...).
  Token values can't contain `; { } < > \`, newlines or `url(`.
- **strings** override UI text by key. The default text and its keys are in
  [`ui/src/strings.ts`](ui/src/strings.ts). Some strings take placeholders such as
  `{client}`, `{provider}`, `{name}` and `{resource}`. Those placeholders are listed next to
  the strings that use them.
- **logo**, **logo_dark** and **favicon** are files in the theme folder.
- **css** is an extra `.css` file in the folder, appended to the generated stylesheet.
- **extends** inherits from another theme. Every theme extends `default` unless it says
  otherwise. Tokens and strings merge, and the extra CSS accumulates.
- Theme folder names use lowercase letters, digits, `-` and `_`. Unknown keys in
  `theme.json` are an error, and so is an extends loop.

**Choosing a theme.** A sign-in uses the client's `theme` (for CIMD clients, `cimd.theme`),
else the resource's `theme`, else `ui.theme`. The account page uses `ui.theme`.

**CSP.** The pages allow no inline scripts or styles. That is why tokens are delivered as a
stylesheet. Your extra CSS must not depend on inline styles. Theme assets are served with a
sandboxing CSP, so an SVG logo can't run script.

**Replacing the UI.** With `ui.dir: path/to/build`, Gatehouse serves your build instead of
the embedded one. It needs `index.html` and `assets/`. The pages are `<issuer>/ui/<page>`
for `login`, `signup`, `forgot`, `reset`, `verify`, `consent`, `account`, `logout`,
`logged-out` and `error`, and they talk to the same-origin JSON API under
`<issuer>/api/v1/`.

**Building the bundled UI.** Run `cd ui && npm ci && npm run build`. `ui/dist` is committed
and embedded with `go:embed`, so a plain `go build` needs no Node.

## Connecting Claude

Whichever Claude you use, first register the MCP server in Gatehouse under `resources`,
with an access rule, and make it serve protected resource metadata. See
[Integrating a resource server](#integrating-a-resource-server).

```yaml
resources:
  - url: https://mcp.example.com/mcp
    name: My MCP server
    scopes: [mcp:tools]
    access: {domains: [example.com]}
```

**claude.ai.** Go to Settings → Connectors → Add custom connector, and enter the MCP
server URL (`https://mcp.example.com/mcp`).

1. Claude finds Gatehouse through the server's protected resource metadata.
2. It registers through CIMD: its `client_id` is a metadata document URL on `claude.ai`.
3. It sends the server URL as `resource`.

`claude.ai` is in `cimd.allowed_hosts` and `cimd.consent_skip_hosts` by default, so people
sign in and go straight back to Claude without a consent screen.

**Claude Code.**

```sh
claude mcp add --transport http NAME https://mcp.example.com/mcp
```

Then authenticate from `/mcp` inside Claude Code. Claude Code receives the code on a
loopback redirect (`http://localhost:<port>/callback`), which `cimd.allow_loopback_redirects`
allows by default. Any program on the computer could be listening on a loopback port, so
**consent is always shown** for loopback redirects, even for hosts in `consent_skip_hosts`.
Consent is never remembered for them either. If your Claude Code version registers with
dynamic client registration instead of a metadata document, set `dcr.enabled: true`.

## Integrating a resource server

This applies to an API or MCP server that accepts Gatehouse access tokens.

### URLs

| What | URL |
|---|---|
| OpenID discovery | `<issuer>/.well-known/openid-configuration` |
| OAuth AS metadata (RFC 8414) | `/.well-known/oauth-authorization-server<issuer path>` |
| JWKS | `<issuer>/jwks.json` |

For `issuer: https://auth.example.com` these are
`https://auth.example.com/.well-known/openid-configuration`,
`https://auth.example.com/.well-known/oauth-authorization-server` and
`https://auth.example.com/jwks.json`. With an issuer path (`https://example.com/auth`),
Gatehouse also answers the other two forms:
`https://example.com/.well-known/oauth-authorization-server/auth` and
`https://example.com/.well-known/openid-configuration/auth`, as well as
`https://example.com/auth/.well-known/oauth-authorization-server`. The JWKS is then at
`https://example.com/auth/jwks.json`.

### Checks

Every request needs these checks:

1. **Header.** `typ` is `at+jwt`, which is how you tell an access token from an ID token.
   `alg` must be on your allowlist of asymmetric algorithms (never HS\* or `none`), and must
   equal the `alg` of the JWK found by `kid`.
2. **Signature.** It verifies against the JWKS. Refetch the JWKS when a `kid` is unknown
   (rate-limit the refetches), so key rotations need no restart.
3. **`iss`** equals the issuer exactly.
4. **`aud`** is a single string and equals your resource URL exactly, as configured, with
   no trailing slash. A token for another resource must be refused.
5. **`exp`** and **`nbf`** hold, with at most 30 seconds of leeway.
6. **`scope`** (space-separated) contains what the endpoint needs.

### Claims

| Claim | |
|---|---|
| `sub` | The stable Gatehouse user ID. It is not the upstream subject, and it doesn't change when people link or unlink providers. |
| `client_id` | The OAuth client, for example a claude.ai metadata URL or `cairn`. |
| `scope` | Granted scopes, space-separated. |
| `roles` | Role names from `roles`. Omitted when there are none. |
| `grant_id` | The grant, which is what users and admins revoke. |
| `email`, `email_verified` | Present only when the `email` scope was granted and the email is verified. Add `email` to a resource's `scopes` if its server needs the address. |
| `auth_time` | When the user signed in. |
| `iat`, `nbf`, `exp`, `jti` | `exp` is 10 minutes after `iat` by default. |

Revoking a grant stops refreshes at once. An access token that was already issued stays
valid until its `exp`, unless the resource server checks with Gatehouse.

### Protected resource metadata and the 401

Serve RFC 9728 metadata at `/.well-known/oauth-protected-resource<path of the resource URL>`.
For `https://mcp.example.com/mcp`, that is `https://mcp.example.com/.well-known/oauth-protected-resource/mcp`:

```json
{
  "resource": "https://mcp.example.com/mcp",
  "authorization_servers": ["https://auth.example.com"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["mcp:tools"]
}
```

Answer a request without a valid token with `401` and:

```
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

Add `error="invalid_token"` when a token was sent but failed the checks. Answer missing
scopes with `403` and `error="insufficient_scope"`.

### Go: the `verifier` package

```go
import "github.com/Imposter/gatehouse/verifier"

v, err := verifier.New(verifier.Config{
	Issuer:          "https://auth.example.com",
	Audience:        "https://mcp.example.com/mcp",
	ResourceName:    "My MCP server",
	ScopesSupported: []string{"mcp:tools"},
	// Algorithms: default all ten asymmetric ones; Leeway: default 30s
})
mux.Handle("GET /.well-known/oauth-protected-resource/mcp", v.MetadataHandler())
mux.Handle("/mcp", v.Middleware(mcpHandler, "mcp:tools"))   // required scopes are optional

// in a handler:
claims := verifier.FromContext(r.Context())   // claims.Subject, claims.HasRole("admin"), ...
```

The package makes every check above. It refetches the JWKS on an unknown `kid` (at most
every 30 seconds) and serves the metadata document. `Middleware` writes the
`WWW-Authenticate` challenges. `v.Verify(ctx, raw)` checks a token without the middleware.
There is a runnable example in
[`examples/resource-server-go`](examples/resource-server-go/main.go).

### Python

[`examples/resource-server-python/check_token.py`](examples/resource-server-python/check_token.py)
does the same with PyJWT: `GatehouseVerifier(issuer, audience)(token)`, plus a
`www_authenticate()` helper. It accepts every asymmetric algorithm Gatehouse signs with and
requires the token's `alg` to match the algorithm of the key it names.

## Ordinary OIDC web apps

A server-side web app such as Cairn or scrape-bot uses Gatehouse as a normal OpenID Connect
provider.

1. Create a secret with `gatehouse secret`. Give the secret to the app and put the hash in
   the config:

   ```yaml
   clients:
     - client_id: cairn
       name: Cairn
       secret_hash: sha256:...
       redirect_uris: [https://cairn.example.com/auth/callback]
       post_logout_redirect_uris: [https://cairn.example.com/]
       access: {any_user: true}
       first_party: true
   ```

2. Point the app's OIDC library at the issuer. It reads
   `<issuer>/.well-known/openid-configuration` and uses the authorization code flow with
   PKCE (S256, required) and the scopes `openid email profile`, plus `roles` if it wants
   roles in the ID token.
3. The ID token's `aud` is the `client_id`, and `sub` is the Gatehouse user ID. The ID token
   carries `email` and `email_verified` with the `email` scope, `name` and `picture` with
   `profile`, and `roles` with `roles`. It also carries `amr`, `auth_time`, `sid` and
   `at_hash`.
4. **Userinfo**: `GET <issuer>/userinfo` with `Authorization: Bearer <access token>`. The
   token needs the `openid` scope.
5. **Logout** (RP-initiated): send the browser to `<issuer>/logout` with `id_token_hint`,
   `post_logout_redirect_uri` (which must be listed in `post_logout_redirect_uris`) and
   optionally `state`. With a valid hint for the current session, Gatehouse signs out at once
   and redirects. Otherwise the user confirms on a logout page.
6. **Revocation** (RFC 7009): `POST <issuer>/revoke` with the client's credentials. Revoking
   a refresh or access token revokes its whole grant.

## Admin

### CLI

The CLI uses the database directly, so run it next to the server. Use
`docker compose exec gatehouse /gatehouse ...` in Docker.

```
gatehouse serve                    run the server (the default)
gatehouse check-config             validate the config and exit
gatehouse keygen ALG FILE          write a new signing key (ES256, EdDSA, RS256, PS384, ...)
gatehouse secret                   generate a client secret or admin token; prints it and its hash
gatehouse users list [QUERY]
gatehouse users invite EMAIL [NAME]
gatehouse users reset-link ID      one-time set-password link
gatehouse users reset-mfa ID       remove TOTP, recovery codes and passkeys
gatehouse users disable ID | enable ID | delete ID
gatehouse grants list [--user ID] [--client ID] [--all]
gatehouse grants revoke ID
gatehouse audit [--event NAME] [--limit N] [--json]
gatehouse version
```

### Admin API

Every call needs `Authorization: Bearer <admin token>`, where the token is the one whose
hash is `admin.token_hash`. The paths are under the issuer:

| Method and path | |
|---|---|
| `GET /admin/api/v1/users?q=` | List or search users. |
| `POST /admin/api/v1/users` | `{"email", "name"}`: invite. Returns `user`, `link`, `emailed`. |
| `DELETE /admin/api/v1/users/{id}` | Delete a user. |
| `POST /admin/api/v1/users/{id}/reset-link` | Returns `{"link"}`. |
| `POST /admin/api/v1/users/{id}/reset-mfa` | Remove second factors and passkeys. |
| `POST /admin/api/v1/users/{id}/disable` | Disable a user. Their refreshes then fail. |
| `POST /admin/api/v1/users/{id}/enable` | Enable a user. |
| `GET /admin/api/v1/grants?user_id=&client_id=&all=true` | List grants. |
| `POST /admin/api/v1/grants/{id}/revoke` | Revoke a grant. |
| `GET /admin/api/v1/audit?event=&limit=` | Audit events: newest first, up to 1000, default 100. |
| `GET /admin/api/v1/clients` | Configured clients. |

## Development

```sh
go test ./...                       # Go tests (server flows, config, keys, CIMD, migrations, verifier)
cd ui && npm ci && npm run dev      # Vite dev server for the UI
cd ui && npm run build              # rebuild ui/dist (commit it)
```

The Vite dev server proxies `/api`, `/theme`, `/login`, `/callback`, `/account`,
`/authorize` and `/logout` to a Gatehouse running on `http://localhost:8080`. See
`ui/vite.config.ts`. `npm run typecheck` type-checks the UI. The UI build emits no inline
scripts or styles, which keeps it compatible with the CSP.

**Schema migrations** are Go code in `internal/migrate`. Each one is a list of portable
operations (create a table, add a column, create an index, run plain SQL), and a dialect
turns them into SQL for one database system. SQLite and PostgreSQL dialects exist. Never edit
a migration that has shipped: append a new `Migration` to `All`. The tests check that the
SQLite schema matches the SQL files the migrations replaced (`internal/migrate/testdata`),
and run the migrations against PostgreSQL when `GATEHOUSE_TEST_POSTGRES` is set, as CI does:

```sh
docker run -d --rm --name gh-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=gatehouse_test -p 127.0.0.1:55432:5432 postgres:17-alpine
GATEHOUSE_TEST_POSTGRES='postgres://postgres:test@127.0.0.1:55432/gatehouse_test?sslmode=disable' go test ./internal/migrate
```

The server itself still runs on SQLite only: the store's queries use `?` placeholders and
rely on SQLite's serialized transactions.
