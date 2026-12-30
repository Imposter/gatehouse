<div align="center">

<img src="docs/icon.png" width="128" height="128" alt="Gatehouse icon">

# Gatehouse

**An identity server for your apps and APIs.**<br>
OAuth 2.1 and OpenID Connect in one static Go binary, with a themeable sign-in UI built in.

[![CI](https://github.com/Imposter/gatehouse/actions/workflows/ci.yml/badge.svg)](https://github.com/Imposter/gatehouse/actions/workflows/ci.yml)
[![Image](https://img.shields.io/badge/image-ghcr.io%2Fimposter%2Fgatehouse-1f5c4a?logo=docker&logoColor=white)](https://github.com/Imposter/gatehouse/pkgs/container/gatehouse)
[![Go](https://img.shields.io/github/go-mod/go-version/Imposter/gatehouse?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS-lightgrey)](#-install)

[Features](#-features) · [Install](#-install) · [Configure](#-configure) · [Protect an API](#-protect-an-api) · [Docs](#-documentation) · [Build from source](#-build-from-source)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-login-dark.png">
  <img src="docs/screenshot-login-light.png" width="380" alt="The Gatehouse sign-in page">
</picture>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-consent-dark.png">
  <img src="docs/screenshot-consent-light.png" width="380" alt="The Gatehouse consent page">
</picture>

<sub>The sign-in and consent pages, in the default theme. They follow the system's light or dark mode.</sub>

</div>

---

Gatehouse signs people in to your web apps, single-page apps, native apps, CLIs and APIs.
It is one binary with the React UI embedded, and it stores its data in SQLite or
PostgreSQL. People sign in with Google or any other OpenID Connect provider, a password or a
passkey. Apps use it through standard OAuth 2.1 and OpenID Connect, so any OIDC library works.

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🔑 Sign-in your way

- **Google** and any other **OpenID Connect** provider
- **OAuth 2.0 providers**: GitHub, Discord, Facebook and X presets, or any with a user info API
- **[Sign in with Apple](docs/configuration.md#sign-in-with-apple)**: Gatehouse signs the client secrets, and
  revokes the tokens when an account is deleted
- **SAML 2.0 identity providers**: ADFS, Okta, Entra ID, Shibboleth
- **Local passwords** and **passkeys**
- **Emailed codes and sign-in links**, which only work in the browser that asked; someone new can
  sign up with one alone, without a password
- **Second factors**: TOTP and passkeys, with recovery codes; opt-in **SMS codes** (Twilio Verify, Twilio or your own webhook, with toll-fraud limits)
- **LDAP and Active Directory** sign-in, with group mapping and sync
- **SCIM 2.0** provisioning from Entra ID or Okta

</td>
<td width="50%" valign="top">

### 🧩 Standards first

- **OAuth 2.1** and **OpenID Connect**, with discovery, dynamic registration and client metadata documents
- **APIs**: resource indicators (RFC 8707), protected resource metadata (RFC 9728), **introspection** (RFC 7662)
- **Services**: **client credentials**, **`private_key_jwt`**, **mTLS** client auth and bound tokens (RFC 8705), **token exchange** (RFC 8693)
- **Your own native apps**: opt-in **[in-app sign-in](docs/in-app-sign-in.md)** without a browser (OAuth 2.0 for First-Party Applications, an IETF draft), with **app attestation** (Apple App Attest, Android key attestation)
- **TVs and CLIs**: **device authorization** (RFC 8628)
- **Call centers and tills**: **CIBA** (poll and ping), approved on the account page
- **Hardening**: **PAR** (RFC 9126), signed request objects (RFC 9101), **JARM**, **DPoP** (RFC 9449)
- **ACR levels** with `acr_values`, essential `acr` claims and **step-up** (RFC 9470 helpers in the Go verifier)
- **Back-channel logout**
- **SAML 2.0 identity provider** for apps that only speak SAML: pairwise NameIDs, signed and encrypted assertions, single logout

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🛡 Strict by default

- **PKCE S256** for every client (confidential ones can opt out per client, for apps that can't send it), and exact redirect URIs
- **Rotating refresh tokens** with reuse detection
- Asymmetric signing only
- A **strict CSP**, with no inline code
- A NIST-style **password policy**, with an optional breached-password check
- **Captchas**: Cloudflare Turnstile or Google reCAPTCHA
- An optional account **lockout**, and optional **wrong-password emails** to the owner

</td>
<td width="50%" valign="top">

### 🎨 Easy theming, in your language

- A theme is a folder with a `theme.json`: **colours, logo, dark mode tokens, UI text** and extra CSS
- Pick a theme per client or per resource, or replace the UI entirely
- Pages and emails are **localized**: English, German, Spanish, French, Brazilian Portuguese, Japanese, Simplified Chinese and right-to-left Arabic
- The language comes from `ui_locales`, the user's choice or the browser

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 👤 Self-service accounts

- An **account page**: profile, email, password, MFA, passkeys, linked sign-ins, sessions and connected apps
- Invites, sign-up and password reset by email (SMTP, Twilio SendGrid or the Twilio Email API)
- **Required actions** after sign-in: verify email, new password, set up MFA, versioned **terms of service**, complete the profile; set by admins or by policy such as `mfa.required_for`
- Nested **groups**, composite and per-app **roles**, typed **user attributes** and **claim mappers** decide what tokens say
- **Organizations** for B2B apps: members with roles, invitations, an organization picker, and sign-in through each organization's own provider

</td>
<td width="50%" valign="top">

### 📦 Small to run

- **One static binary**, or a distroless image for amd64 and arm64
- **SQLite** by default, **PostgreSQL** for several instances
- **Realms** serve several tenants from one server
- A CLI, an admin API and an **admin console** at `/admin`, with viewer, operator and admin levels
- Clients, resources and roles can be added at runtime, without a restart
- Support staff can **sign in as a user**: off by default, time-limited, audited, and the user is told
- **Webhooks** for every audited event: signed, retried, Standard Webhooks
- **OpenTelemetry** metrics (Prometheus `/metrics` or OTLP), **traces**, and `/readyz`

</td>
</tr>
</table>

## 📦 Install

### Docker

```sh
docker run -d --name gatehouse -p 8080:8080 \
  -v "$PWD/gatehouse.yaml:/etc/gatehouse/gatehouse.yaml:ro" \
  -v gatehouse-data:/data \
  ghcr.io/imposter/gatehouse:edge
```

Or use [`compose.yaml`](compose.yaml), which builds the image from source:

```sh
docker compose up -d
```

| Tag | Built from |
|---|---|
| `edge` | the latest commit on `main` |
| `sha-<short>` | one commit on `main` |
| `X.Y.Z`, `X.Y`, `latest` | a release tag |

The image runs as nonroot and keeps its data in `/data`. Put every `${VAR}` the config uses
in a `.env` file next to `compose.yaml`. Admin commands run inside the container:
`docker compose exec gatehouse /gatehouse users list`.

### Binary

```sh
CGO_ENABLED=0 go build -o gatehouse ./cmd/gatehouse   # the UI is embedded, so no Node is needed
./gatehouse serve --config gatehouse.yaml
```

On first start Gatehouse creates its data folder, a signing key per algorithm, the key that
encrypts TOTP secrets and the database schema. Back up the folder.

### TLS

Gatehouse speaks plain HTTP. Put a TLS reverse proxy in front of it, make `issuer` the
public https URL and list the proxy in `trusted_proxies`. With Caddy:

```
auth.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

`GET <issuer>/healthz` returns `{"status":"ok"}`.

## ⚙️ Configure

Configuration is one YAML file. Start from [`gatehouse.example.yaml`](gatehouse.example.yaml),
which is commented and works as it is. A minimal setup with Google sign-in and one API
looks like this:

```yaml
issuer: https://auth.example.com
trusted_proxies: [127.0.0.1]

upstreams:
  - id: google
    issuer: https://accounts.google.com
    client_id: ${GOOGLE_CLIENT_ID}
    client_secret: ${GOOGLE_CLIENT_SECRET}

resources:
  - url: https://api.example.com/notes
    name: Notes API
    scopes: [notes:read, notes:write]
    access: {domains: [example.com]}
```

At Google, register the redirect URI `https://auth.example.com/callback/google`. Check a
config without starting the server:

```sh
gatehouse check-config --config gatehouse.yaml
```

<details>
<summary><b>CLI commands</b></summary>

<br>

```
gatehouse serve                    run the server (the default)
gatehouse check-config             validate the config and exit
gatehouse keygen ALG FILE          write a new signing key (ES256, EdDSA, RS256, PS384, ...)
gatehouse secret                   generate a client secret or admin token; prints it and its hash
gatehouse users list [QUERY]
gatehouse users invite EMAIL [NAME]
gatehouse users reset-link ID      one-time set-password link
gatehouse users reset-mfa ID       remove TOTP, recovery codes and passkeys
gatehouse users unlock ID          end a lockout
gatehouse users require ID [ACTION...]  actions for the next sign-in (none: clear them)
gatehouse users disable ID | enable ID | delete ID
gatehouse grants list [--user ID] [--client ID] [--all]
gatehouse grants revoke ID
gatehouse audit [--event NAME] [--limit N] [--json]
gatehouse clients list | show ID | create FILE | update ID FILE | delete ID | rotate-secret ID
gatehouse version
```

Every command reads `--config` (default `$GATEHOUSE_CONFIG`, else `./gatehouse.yaml`). Flags
can go anywhere: before the command, between its words or after its arguments. An argument
that starts with `-` goes after `--`. The
admin API is described in [Administration](docs/admin.md).

</details>

## 🔌 Protect an API

List each API under `resources`. Its URL becomes the `aud` of the access tokens issued for
it, so a token for one API is refused by another. Web apps and SPAs go under `clients`, and
their OIDC library finds everything else through `<issuer>/.well-known/openid-configuration`.

For a Go API, the [`verifier`](verifier) package checks tokens, serves RFC 9728 protected
resource metadata and writes the `401` challenge:

```go
v, _ := verifier.New(verifier.Config{
	Issuer:   "https://auth.example.com",
	Audience: "https://api.example.com/notes",
})
mux.Handle("GET /.well-known/oauth-protected-resource/notes", v.MetadataHandler())
mux.Handle("/notes/", v.Middleware(notesHandler, "notes:read"))
```

There is a [Python example](examples/resource-server-python/check_token.py) too, and
[Resource servers](docs/resource-servers.md) lists the checks for any other language.

## 📚 Documentation

| Guide | What it covers |
|---|---|
| [Configuration](docs/configuration.md) | Every key: realms, upstreams, LDAP and SCIM, local accounts, passkeys, SMS, email (SMTP, SendGrid or Twilio Email), roles, groups, attributes, claim mappers, resources, clients, service clients, mTLS, CIMD, DCR, tokens, rate limits, webhooks, metrics, telemetry |
| [Directories](docs/directory.md) | LDAP and Active Directory sign-in, group mapping and sync; SCIM 2.0 provisioning from Entra ID and Okta |
| [Organizations](docs/organizations.md) | B2B organizations: members and roles, invitations, the organization picker, org claims, home realm discovery |
| [Accounts](docs/accounts.md) | Sign-up, invites, password reset, email links, MFA, the account page, `amr` values |
| [SAML](docs/saml.md) | Gatehouse as a SAML 2.0 identity provider (service providers, NameIDs, attributes, encryption, IdP-initiated sign-in, logout) and SAML upstreams (strict response checks) |
| [Security](docs/security.md) | Protocol and browser protections, password policy, captchas, lockout, rate limits, email limits, reporting a vulnerability |
| [Signing keys](docs/signing.md) | The ten algorithms, choosing one per client or resource, key rotation |
| [Theming](docs/theming.md) | `theme.json`, tokens, strings, logos, CSP rules, replacing the UI |
| [Localization](docs/localization.md) | Languages, how a page's is chosen, emails, per-language theme text, adding a language |
| [Resource servers](docs/resource-servers.md) | Discovery URLs, the token checks, claims, introspection, protected resource metadata |
| [In-app sign-in](docs/in-app-sign-in.md) | Signing people in on your own native app's screens, without a browser: setup, protocol, passkeys and trade-offs |
| [Web apps](docs/web-apps.md) | Connecting an app with any OpenID Connect library, client authentication, services, logout, revocation |
| [Protecting sites](docs/protect-sites.md) | Signing people in to websites that have no OpenID Connect support, with Traefik, nginx, Caddy or gatehouse-proxy alone |
| [Administration](docs/admin.md) | The CLI, the admin API and the admin console: users, groups, roles, attributes, organizations, webhooks, runtime clients and resources, impersonation |
| [Observability](docs/observability.md) | Webhooks (events, signatures, retries, verifying them), metrics (Prometheus, OTLP), tracing and what it never records, health and readiness |
| [Development](docs/development.md) | Tests, the UI dev server, migrations, CI and images |

## 🛠 Build from source

Needs Go 1.27. Node 24 is needed only to change the UI.

```sh
go test ./...                       # the Go tests
cd ui && npm ci && npm run build    # rebuild ui/dist after a UI change (it is committed)
docker build -t gatehouse .         # the image
```

<details>
<summary><b>Project layout</b></summary>

<br>

| Path | |
|---|---|
| `cmd/gatehouse` | The CLI and server entry point |
| `internal/server` | HTTP handlers: OAuth, OIDC, sign-in, accounts, admin API |
| `internal/store` | The GORM models, migrations and queries, for SQLite and PostgreSQL |
| `internal/upstream`, `internal/ldapdir` | The providers and directories people sign in with |
| `internal/cimd` | Client ID Metadata Document fetching |
| `internal/jwks` | Fetching the keys clients publish at a `jwks_uri` |
| `verifier` | The Go package for resource servers |
| `ui` | The React UI, with its build in `ui/dist` |
| `examples` | Resource servers and back-channel logout receivers in Go and Python |
| `scripts/screenshots` | Renders the screenshots above |

</details>

See [Development](docs/development.md) for the rest.

## 📄 License

Gatehouse is released under the [MIT License](LICENSE).

---

<div align="center">
<sub>Built with Go, GORM and React.</sub>
</div>
