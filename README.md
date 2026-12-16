# wicket

A small self-hosted OAuth 2.1 authorization server for MCP servers, so Claude (claude.ai,
Claude Code) can sign in to your own MCP servers without running Keycloak.

wicket is only the authorization server. Users always sign in at an external OpenID Connect
identity provider (Google, or any OIDC issuer). Your MCP servers are resource servers: they
check wicket's short-lived JWT access tokens against its JWKS, with no call back to wicket.

```
Claude ──/authorize──▶ wicket ──login──▶ Google (or any OIDC IdP)
   │                     │  allowlist, consent
   │◀──code (+iss)───────┘
   │──/token (PKCE, resource)──▶ wicket ──▶ access JWT (aud = MCP server URL) + refresh token
   └──Bearer JWT──▶ your MCP server (checks signature, iss, aud, exp against wicket's JWKS)
```

It follows the [MCP authorization spec (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization):

- **Metadata:** RFC 8414 authorization server metadata, including the path-insertion form
  when the issuer has a path, `client_id_metadata_document_supported: true` and
  `authorization_response_iss_parameter_supported: true`. It also serves `/authorize`,
  `/token`, `/revoke` (RFC 7009) and `/jwks.json`.
- **Client registration:** Client ID Metadata Documents (CIMD) first. A client's `client_id`
  is an https URL whose document is fetched from allowlisted hosts only. Dynamic Client
  Registration (RFC 7591) is off by default.
- **Authorization requests:** PKCE S256 is required. Redirect URIs must match exactly, except
  that loopback redirect URIs may use any port (RFC 8252 §7.3). The authorization response
  carries `iss` (RFC 9207).
- **Resource indicators:** RFC 8707 `resource` is required. Each configured resource URL
  becomes the token's `aud`, and unknown resources are refused with `invalid_target`.
- **Access tokens:** RS256 JWTs (RFC 9068 `at+jwt`) that live 10 minutes.
- **Refresh tokens:** opaque and stored hashed. They rotate on every use. A reused refresh
  token revokes its whole family. They have a sliding lifetime of 14 days and an absolute
  lifetime of 90 days.
- **Access policy:** an allowlist of users (emails or IdP subjects) per resource, and a
  consent page with CSRF protection. Consent is skipped for allowlisted first-party clients
  like claude.ai, except for loopback redirects.
- **Operations:** rate limits, an audit log, and the admin CLI (`wicket grants list|revoke`,
  `wicket audit`).

It is built on the `mcp` Python SDK's authorization-server pieces: its
`OAuthAuthorizationServerProvider` protocol and its authorize, token and registration
handlers. It also uses FastAPI, Authlib (upstream OIDC), SQLAlchemy 2 with Alembic (SQLite by
default), and Pydantic settings.

## Deploying

### 1. Create an OAuth client at your identity provider

For Google, go to Google Cloud console → APIs & Services → Credentials → *Create OAuth client
ID* → *Web application*. Then:

- Add `https://auth.example.com/callback` as an authorized redirect URI. In general this is
  `<WICKET_ISSUER>/callback`.
- Note the client ID and client secret.

Any other OIDC provider works the same way. wicket reads
`<WICKET_UPSTREAM_ISSUER>/.well-known/openid-configuration` and asks for
`openid email profile`.

### 2. Prepare secrets and the resource list

```bash
mkdir -p secrets
openssl rand -base64 48 > secrets/session_secret
printf '%s' 'GOCSPX-…' > secrets/upstream_client_secret
docker compose build && docker run --rm wicket:latest wicket keygen > secrets/signing_key.pem
cp resources.example.json resources.json   # then edit it
```

`resources.json` lists the MCP servers wicket issues tokens for, and who may use them:

```json
[
  {
    "url": "https://finance.example.com/mcp",
    "name": "Cairn",
    "allowed_emails": ["you@example.com"]
  },
  {
    "url": "https://scrape.example.com/mcp",
    "name": "scrape-bot",
    "scopes": ["scrape:read", "scrape:write"],
    "allowed_emails": ["you@example.com"],
    "allowed_subjects": ["110248495921238986420"]
  }
]
```

- `url` is the MCP endpoint exactly as clients use it. It becomes the token's `aud`, written
  in canonical form: lowercase scheme and host, no trailing slash.
- A user is allowed when their IdP `sub` is in `allowed_subjects`, or their **verified**
  email is in `allowed_emails`. `"allow_any_user": true` lets anyone who can sign in at the
  IdP through. A resource must have one of these three.
- `scopes` is optional. A client that asks for no scope gets all of the resource's scopes.

### 3. Run it

Edit `compose.yaml` (issuer, upstream client ID) and start it:

```bash
docker compose up -d
```

Put it behind your TLS reverse proxy (Caddy, nginx, Traefik) at the issuer URL. The container
listens on port 8000 and trusts `X-Forwarded-For` from any proxy (`--forwarded-allow-ips '*'`).
So publish port 8000 only to the proxy, as the example compose file does by binding to
`127.0.0.1`. Migrations run automatically at start; `wicket migrate` also runs them.

Without Docker:

```bash
uv sync
cp .env.example .env   # then edit it
uv run wicket serve --port 8000
```

### Configuration

All settings are environment variables. Any of them can instead be read from a file with a
`_FILE` suffix, for Docker secrets: for example, `WICKET_SECRET_KEY_FILE=/run/secrets/session_secret`
or `WICKET_RESOURCES_FILE=/run/config/resources.json`.

| Variable | Default | Meaning |
|---|---|---|
| `WICKET_ISSUER` | (required) | Public base URL, e.g. `https://auth.example.com`. Becomes `iss` exactly. May have a path. |
| `WICKET_SECRET_KEY` | (required) | Signs the short-lived login/consent session cookie. |
| `WICKET_UPSTREAM_ISSUER` | (required) | The OIDC identity provider, e.g. `https://accounts.google.com`. |
| `WICKET_UPSTREAM_CLIENT_ID` / `_SECRET` | (required) | wicket's OAuth client at the identity provider. |
| `WICKET_UPSTREAM_SCOPES` | `openid email profile` | |
| `WICKET_RESOURCES` | `[]` | JSON list of resources, as above. |
| `WICKET_SIGNING_KEY` | generated | PEM RSA private key. If unset, one is generated in `WICKET_DATA_DIR/signing-key.pem`. |
| `WICKET_PREVIOUS_SIGNING_KEYS` | | PEM keys still published in the JWKS after a rotation. |
| `WICKET_DATABASE_URL` | `sqlite:///./data/wicket.db` | Any SQLAlchemy URL. |
| `WICKET_DATA_DIR` | `./data` | |
| `WICKET_ACCESS_TOKEN_TTL` | `600` | Seconds. |
| `WICKET_REFRESH_TOKEN_SLIDING_TTL` | `1209600` (14 days) | A refresh token unused for this long expires. |
| `WICKET_REFRESH_TOKEN_ABSOLUTE_TTL` | `7776000` (90 days) | Every grant ends after this long; then the user signs in again. |
| `WICKET_CIMD_ALLOWED_HOSTS` | `["claude.ai"]` | Hosts that client_id metadata documents may be fetched from. |
| `WICKET_CIMD_REDIRECT_HOSTS` | `[]` | Extra https redirect hosts allowed in documents, besides the client_id's own host. |
| `WICKET_CIMD_ALLOW_LOOPBACK_REDIRECTS` | `true` | Allow `http://localhost` / `127.0.0.1` redirect URIs (Claude Code and other CLI clients). |
| `WICKET_CIMD_MAX_BYTES`, `WICKET_CIMD_TIMEOUT` | `16384`, `5` | Fetch limits. |
| `WICKET_CONSENT_SKIP_CLIENT_HOSTS` | `["claude.ai"]` | Metadata-document clients on these hosts skip the consent page (https redirects only). |
| `WICKET_DCR_ENABLED` | `false` | Turn on RFC 7591 `/register`. |
| `WICKET_DCR_REDIRECT_HOSTS` | `["claude.ai","claude.com"]` | https redirect hosts DCR clients may register. |
| `WICKET_DCR_ALLOW_LOOPBACK_REDIRECTS` | `true` | |
| `WICKET_DCR_MAX_CLIENTS` | `50` | Registration stops at this many clients. |
| `WICKET_RATE_LIMIT_AUTHORIZE` / `_TOKEN` / `_REGISTER` | `30` / `60` / `10` | Requests per minute per client IP. |

### Rotating the signing key

1. Generate a new key with `wicket keygen`.
2. Make it the new `WICKET_SIGNING_KEY`.
3. Put the old one in `WICKET_PREVIOUS_SIGNING_KEYS`, so that tokens already issued stay
   verifiable.
4. After `WICKET_ACCESS_TOKEN_TTL`, plus however long your resource servers cache the JWKS,
   drop the old key.

## Registering a resource server

1. Add it to `WICKET_RESOURCES` with its exact MCP URL and its allowlist, then restart wicket.
2. In the MCP server, publish protected resource metadata that points at wicket, and check
   tokens as described in
   [How a resource server integrates](#how-a-resource-server-integrates).

## Connecting Claude

The MCP server URL is the resource URL, e.g. `https://finance.example.com/mcp`.

- **claude.ai:** Settings → Connectors → *Add custom connector*, then enter the MCP server
  URL. Claude discovers wicket through the server's protected resource metadata and sends
  you to your identity provider to sign in. Consent is skipped for claude.ai by default.
- **Claude Code:**

  ```bash
  claude mcp add --transport http cairn https://finance.example.com/mcp
  ```

  Then run `/mcp` in Claude Code and pick the server to sign in. Claude Code receives the
  redirect on `localhost`, so wicket always shows the consent page for it, naming the
  `localhost` redirect.

If a client is refused, wicket logs `refused client metadata document <client_id>: <reason>`.
The usual fix depends on the reason:

- **Host not on the allowlist:** add the client's host to `WICKET_CIMD_ALLOWED_HOSTS`.
- **Client doesn't use metadata documents:** enable DCR (`WICKET_DCR_ENABLED=true`). Its
  redirect-host allowlist and client cap keep it narrow.

## How a resource server integrates

This section is the contract between wicket and an MCP server. For working code, see
[`examples/resource_server.py`](examples/resource_server.py) and its tests in
[`tests/test_e2e.py`](tests/test_e2e.py). It has a `WicketTokenVerifier` you can copy (it
needs PyJWT, cryptography, httpx2 and the `mcp` SDK, not wicket), wired into the SDK's
`MCPServer`.

These examples assume wicket at `https://auth.example.com` and the MCP server at
`https://finance.example.com/mcp`.

**1. Publish protected resource metadata (RFC 9728).**
`GET https://finance.example.com/.well-known/oauth-protected-resource/mcp` returns:

```json
{
  "resource": "https://finance.example.com/mcp",
  "authorization_servers": ["https://auth.example.com"],
  "scopes_supported": ["finance:read"],
  "bearer_methods_supported": ["header"]
}
```

- `resource` must be exactly the `url` configured in wicket.
- Leave `scopes_supported` out if the resource has no scopes.

**2. Challenge unauthenticated requests.** Answer a missing, invalid or expired token with
`401` and this header:

```
WWW-Authenticate: Bearer resource_metadata="https://finance.example.com/.well-known/oauth-protected-resource/mcp"
```

Answer a valid token that lacks a scope you need with `403` and
`error="insufficient_scope", scope="…"`. The `mcp` SDK's `MCPServer` does both when
`AuthSettings` is set.

**3. Verify every access token locally.**

- **Where to get keys:** fetch the JWKS from `https://auth.example.com/jwks.json`. It is
  also listed as `jwks_uri` in `https://auth.example.com/.well-known/oauth-authorization-server`.
- **Caching:** cache the JWKS for about 5 minutes. Refetch it when a token has an unknown
  `kid`, at most every 30 seconds.

| Check | Required value |
|---|---|
| header `alg` | `RS256`. Pin it, and never accept `none` or HS*. |
| header `typ` | `at+jwt` |
| header `kid` | a key in the JWKS |
| signature | valid for that key |
| `iss` | exactly `https://auth.example.com` (string comparison, no trailing slash) |
| `aud` | exactly your resource URL, `https://finance.example.com/mcp`. It is a single string. Refuse anything else, including other resources wicket serves. |
| `exp`, `iat` | present; `exp` in the future (leeway of 30 seconds or less) |
| `scope` | space-separated; check it contains what the request needs |

With PyJWT:

```python
claims = jwt.decode(
    token, key, algorithms=["RS256"],
    issuer="https://auth.example.com",
    audience="https://finance.example.com/mcp",
    leeway=30,
    options={"require": ["exp", "iat", "iss", "aud", "sub", "client_id"]},
)
```

**4. Identify the user from the claims.**

- `sub`: the user's subject at the upstream identity provider, passed through unchanged.
  With Google, it is the same `sub` a Google SSO login to your app sees. It is the stable
  identifier.
- `email`: present only when the identity provider verified it.
- `client_id`: the MCP client, e.g. claude.ai's metadata document URL.
- `sid`: the wicket grant, to match against `wicket grants list` and the audit log.
- `jti`: unique per token.

**5. Don't:**

- accept tokens from query strings;
- forward the token to other services;
- expect instant revocation. A revoked grant stops refreshing at once, but access tokens
  already issued stay valid until `exp` (10 minutes at most).

With the `mcp` Python SDK:

```python
mcp = MCPServer(
    "cairn",
    token_verifier=WicketTokenVerifier("https://auth.example.com", "https://finance.example.com/mcp"),
    auth=AuthSettings(
        issuer_url="https://auth.example.com",
        resource_server_url="https://finance.example.com/mcp",
        required_scopes=["finance:read"],   # or None
        validate_token_resource=True,
    ),
)
```

**Switching an existing Keycloak-backed server (like scrape-bot) to wicket.** It is mostly
configuration:

- point the issuer and JWKS URL at wicket;
- keep the exact audience check;
- read identity from `sub` and `email` instead of Keycloak-specific claims such as
  `preferred_username`;
- update `authorization_servers` in the protected resource metadata.

## Administration

```bash
wicket grants list [--all] [--subject EMAIL_OR_SUB] [--client CLIENT_ID] [--json]
wicket grants revoke GRANT_ID | --subject EMAIL_OR_SUB | --client CLIENT_ID
wicket audit [--limit 50] [--event refresh_reuse_detected]
wicket migrate
wicket keygen
```

In Docker, run them as `docker compose exec wicket wicket grants list`.

A grant is one user's authorization of one client for one resource. Revoking it ends its
refresh tokens.

The audit log records these events: `code_issued`, `grant_created`, `token_refreshed`,
`grant_revoked`, `refresh_reuse_detected`, `code_reuse_detected`, `login_denied`,
`consent_denied`, `refresh_denied` and `client_registered`. It never records token values,
and no personal data goes into URLs. The one URL parameter wicket adds is the opaque login
request ID.

## Security notes

- **CIMD fetches:** only to allowlisted hosts, over https on port 443, with no userinfo,
  query or dot segments. The host must resolve to public addresses only. Redirects are not
  followed, and the size and time are capped. Documents are cached in the database (bounded
  `Cache-Control` max-age); failures are cached for a minute. A document must have a
  `client_id` equal to its URL and must be for a public client (`none` auth, no
  `client_secret`). Its https redirect URIs must be on its own host or in
  `WICKET_CIMD_REDIRECT_HOSTS`.
- **Stored secrets:** authorization codes, refresh tokens, login request IDs and DCR client
  secrets are stored as SHA-256 hashes. Codes are single-use; a replayed code revokes the
  grant it produced.
- **Refresh tokens:** a refresh rechecks the resource's allowlist, so removing a user from
  `allowed_emails` cuts them off at their next refresh. A concurrent double use counts as
  reuse.
- **Consent page:** has a CSRF token bound to the session. It is not frameable, and its
  responses carry `Referrer-Policy: no-referrer`. The session cookie is `HttpOnly`,
  `SameSite=Lax`, `Secure` on https and short-lived.
- **Rate limits:** in memory and per process. Run one instance, or put limits at the proxy
  too.

## Development

```bash
uv sync
uv run pytest
```

The tests run every flow in-process (httpx ASGI transports) against a fake OIDC identity
provider and mocked metadata-document hosts. They cover:

- the full code + PKCE flow, consent and CSRF;
- the user allowlist;
- CIMD allowlist and SSRF refusals, and redirect URI matching;
- missing and unknown resources;
- refresh rotation and reuse detection, lifetimes and revocation;
- DCR, rate limits and the CLI;
- an end-to-end test where the `mcp` SDK's `MCPServer` accepts wicket's tokens and refuses
  ones for another audience.
