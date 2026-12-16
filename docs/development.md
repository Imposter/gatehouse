# Development

[← Back to the README](../README.md)

```sh
go test ./...                       # Go tests (server flows, config, keys, CIMD, migrations, verifier)
cd ui && npm ci && npm run dev      # Vite dev server for the UI
cd ui && npm run build              # rebuild ui/dist (commit it)
```

The Vite dev server proxies `/api`, `/theme`, `/login`, `/callback`, `/account`,
`/authorize` and `/logout` to a Gatehouse running on `http://localhost:8080`. See
`ui/vite.config.ts`. `npm run typecheck` type-checks the UI. The UI build emits no inline
scripts or styles, which keeps it compatible with the CSP.

## Schema migrations

Schema migrations are Go code in `internal/migrate`. Each one is a list of portable
operations (create a table, add a column, create an index, run plain SQL), and a dialect
turns them into SQL for one database system. SQLite and PostgreSQL dialects exist. Never edit
a migration that has shipped: append a new `Migration` to `All`. The tests check that the
SQLite schema matches the SQL files the migrations replaced (`internal/migrate/testdata`),
and run the migrations against PostgreSQL when `GATEHOUSE_TEST_POSTGRES` is set, as CI does:

```sh
docker run -d --rm --name gh-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=gatehouse_test -p 127.0.0.1:55432:5432 mirror.gcr.io/library/postgres:17-alpine
GATEHOUSE_TEST_POSTGRES='postgres://postgres:test@127.0.0.1:55432/gatehouse_test?sslmode=disable' go test ./internal/migrate
```

The server itself still runs on SQLite only: the store's queries use `?` placeholders and
rely on SQLite's serialized transactions.

## Continuous integration and images

CI (`.github/workflows/ci.yml`) runs on every push and pull request:

- **go**: `go vet`, `gofmt` and the tests with the race detector, with the migrations run
  on SQLite and PostgreSQL.
- **ui**: type-checks and builds the UI, and checks that the committed `ui/dist` matches the
  source.
- **image**: builds `linux/amd64` and `linux/arm64` images and publishes them to
  `ghcr.io/imposter/gatehouse`. Pull requests build the image but publish nothing.

| Push | Image tags |
|---|---|
| `main` | `edge`, `sha-<short>` |
| tag `vX.Y.Z` | `X.Y.Z`, `X.Y`, `latest` |

The base images and the QEMU `binfmt` image come from Google's Docker Hub mirror
(`mirror.gcr.io`), pinned by digest. Dependabot proposes new digests and action versions
weekly.

## Screenshots

The README screenshots come from a throwaway server with a made-up config and account
(`scripts/screenshots/demo.yaml`), rendered in light and dark with headless Chrome. To
regenerate them:

```sh
./scripts/screenshots/run.sh
```
