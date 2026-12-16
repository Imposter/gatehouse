<div align="center">

<img src="docs/icon.png" width="128" height="128" alt="Gatehouse icon">

# Gatehouse

**A small identity server for your apps and MCP servers.**<br>
OAuth 2.1 and OpenID Connect in one static Go binary, with a themeable sign-in UI built in.

[![CI](https://github.com/Imposter/gatehouse/actions/workflows/ci.yml/badge.svg)](https://github.com/Imposter/gatehouse/actions/workflows/ci.yml)
[![Image](https://img.shields.io/badge/image-ghcr.io%2Fimposter%2Fgatehouse-2f5bd3?logo=docker&logoColor=white)](https://github.com/Imposter/gatehouse/pkgs/container/gatehouse)
[![Go](https://img.shields.io/github/go-mod/go-version/Imposter/gatehouse?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS-lightgrey)](#-install)

[Features](#-features) · [Install](#-install) · [Configure](#-configure) · [Connect Claude](#-connect-claude) · [Docs](#-documentation) · [Build from source](#-build-from-source)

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

Gatehouse replaces Keycloak when all you have is a handful of apps and MCP servers. It is one
binary with SQLite inside (no CGO, no separate database), and the React UI is embedded.
People sign in with Google or any other OpenID Connect provider, a password or a passkey.
Claude and Claude Code connect to your MCP servers through it with no extra setup.

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🔑 Sign-in your way
**Upstream OpenID Connect providers** (Google or any issuer), **local password accounts**
and **passkeys**. TOTP and passkeys work as second factors, with recovery codes.

</td>
<td width="50%" valign="top">

### 🤖 Built for MCP
Claude registers with **Client ID Metadata Documents**. Tokens are bound to one resource
with **RFC 8707**, and resource servers get **RFC 9728** metadata from a small Go package.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🛡 Strict by default
**PKCE S256 for every client**, exact redirect URIs, **rotating refresh tokens** with reuse
detection, asymmetric signing only and a **strict CSP** with no inline code.

</td>
<td width="50%" valign="top">

### 🎨 Easy theming
A theme is a folder with a `theme.json`: **colours, logo, dark mode tokens, UI text** and
extra CSS. Pick a theme per client or per resource, or replace the UI.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 👤 Self-service accounts
An **account page** for profile, email, password, MFA, passkeys, linked sign-ins, sessions
and connected apps. Invites, sign-up and password reset by email.

</td>
<td width="50%" valign="top">

### 📦 Small to run
**One static binary** or a distroless image for amd64 and arm64. Keys are generated on first
start. A CLI and an admin API manage users, grants and the **audit log**.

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

On first start Gatehouse creates its data folder, the SQLite database, a signing key per
algorithm and the key that encrypts TOTP secrets. Back up the folder.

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
which is commented and works as it is. A minimal setup with Google sign-in and one MCP
server looks like this:

```yaml
issuer: https://auth.example.com
trusted_proxies: [127.0.0.1]

upstreams:
  - id: google
    issuer: https://accounts.google.com
    client_id: ${GOOGLE_CLIENT_ID}
    client_secret: ${GOOGLE_CLIENT_SECRET}

resources:
  - url: https://mcp.example.com/mcp
    name: My MCP server
    scopes: [mcp:tools]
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
gatehouse users disable ID | enable ID | delete ID
gatehouse grants list [--user ID] [--client ID] [--all]
gatehouse grants revoke ID
gatehouse audit [--event NAME] [--limit N] [--json]
gatehouse version
```

Every command reads `--config` (default `$GATEHOUSE_CONFIG`, else `./gatehouse.yaml`). The
admin API is described in [Administration](docs/admin.md).

</details>

## 🤖 Connect Claude

Register the MCP server under `resources` as above, and have it serve protected resource
metadata ([how](docs/resource-servers.md)). Then:

- **claude.ai**: Settings → Connectors → Add custom connector, and enter
  `https://mcp.example.com/mcp`. Claude finds Gatehouse, registers itself and sends people
  straight back after they sign in.
- **Claude Code**: run the command below, then authenticate from `/mcp`. Claude Code always
  gets a consent screen, because it receives the code on a loopback port.

```sh
claude mcp add --transport http my-server https://mcp.example.com/mcp
```

For a Go resource server, the [`verifier`](verifier) package checks tokens, serves the
metadata and writes the `401` challenge:

```go
v, _ := verifier.New(verifier.Config{
	Issuer:   "https://auth.example.com",
	Audience: "https://mcp.example.com/mcp",
})
mux.Handle("GET /.well-known/oauth-protected-resource/mcp", v.MetadataHandler())
mux.Handle("/mcp", v.Middleware(mcpHandler, "mcp:tools"))
```

There is a [Python example](examples/resource-server-python/check_token.py) too.

## 📚 Documentation

| Guide | What it covers |
|---|---|
| [Configuration](docs/configuration.md) | Every key: upstreams, local accounts, passkeys, SMTP, roles, resources, clients, CIMD, DCR, tokens, rate limits |
| [Accounts](docs/accounts.md) | Sign-up, invites, password reset, email links, MFA, the account page, `amr` values |
| [Security](docs/security.md) | Protocol and browser protections, lockout, rate limits, email limits, reporting a vulnerability |
| [Signing keys](docs/signing.md) | The ten algorithms, choosing one per client or resource, key rotation |
| [Theming](docs/theming.md) | `theme.json`, tokens, strings, logos, CSP rules, replacing the UI |
| [Connecting Claude](docs/connecting-claude.md) | claude.ai and Claude Code in detail |
| [Resource servers](docs/resource-servers.md) | Discovery URLs, the token checks, claims, protected resource metadata |
| [Web apps](docs/web-apps.md) | Using Gatehouse as a plain OpenID Connect provider, logout, revocation |
| [Administration](docs/admin.md) | The CLI and the admin API |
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
| `internal/server` | HTTP handlers: OAuth, OIDC, sign-in, accounts, admin API, themes |
| `internal/store` | The SQLite store |
| `internal/migrate` | Schema migrations as Go code, for SQLite and PostgreSQL |
| `internal/cimd` | Client ID Metadata Document fetching |
| `verifier` | The Go package for resource servers |
| `ui` | The React UI, with its build in `ui/dist` |
| `examples` | Resource servers in Go and Python |
| `scripts/screenshots` | Renders the screenshots above |

</details>

See [Development](docs/development.md) for the rest.

## 📄 License

Gatehouse is released under the [MIT License](LICENSE).

---

<div align="center">
<sub>Built with Go, SQLite and React.</sub>
</div>
