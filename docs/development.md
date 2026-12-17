# Development

[← Back to the README](../README.md)

```sh
go test ./...                       # Go tests on SQLite (server flows, store, config, keys, CIMD, client JWKS, verifier)
cd ui && npm ci && npm run dev      # Vite dev server for the UI
cd ui && npm run build              # rebuild ui/dist (commit it)
```

The Vite dev server proxies `/api`, `/theme`, `/login`, `/callback`, `/account`,
`/authorize` and `/logout` to a Gatehouse running on `http://localhost:8080`. See
`ui/vite.config.ts`. `npm run typecheck` type-checks the UI. The UI build emits no inline
scripts or styles, which keeps it compatible with the CSP.

## The database and migrations

The store (`internal/store`) uses [GORM](https://gorm.io) and runs on SQLite (through the
pure-Go `modernc.org/sqlite` driver, so builds need no cgo) or PostgreSQL.

- **The schema is code.** Every table is a model in `internal/store/models.go`. A fresh
  database is created from the models in one step.
- **Changes are migrations in code.** `migrations` in `internal/store/schema.go` is a
  [gormigrate](https://github.com/go-gormigrate/gormigrate) list, applied in order and
  recorded in `gatehouse_migrations`. To change the schema, change the model and append a
  migration that makes the same change (`tx.Migrator().AddColumn(...)`, a local struct for a
  new table, or `tx.Exec` for data). Never edit a migration that has shipped. A fresh
  database gets every migration marked as applied, since the models already include them.
- **Databases from before GORM** (schema version `006_wider_sources`, recorded in
  `schema_migrations`) are adopted as they are. `TestModelsMatchLegacySchema` checks that
  every model column exists in such a database.
- **Transactions on PostgreSQL** run at `SERIALIZABLE` and are retried, after a random
  pause, on a serialization conflict, so read-then-write steps (registration caps, one-time
  links) behave as they do on SQLite, where one connection runs everything in order. A
  function passed to `s.tx` may run more than once and must set its results afresh.
  - Guess counting, known networks and deleting a user (`s.txAccount`) take a lock on the
    account instead, so a burst of guesses queues rather than running out of retries.
    Callers for one account queue in the process first, so they hold at most one pooled
    connection per instance.
  - A transaction that creates a row another request may create at the same moment (a first
    sign-in) uses `s.txInsert`, which runs once more after a unique violation.
- **Deleting a user** deletes their rows in every table of theirs explicitly
  (`deleteUserRows`, which also ends their sign-ins in progress), and the schema's
  references cascade as well. It holds the account's lock, like guess counting. Embedded structs in models must be exported:
  GORM ignores the fields of an unexported one, references included.
- **Start-up** migrates in one PostgreSQL transaction holding an advisory lock for the
  schema (it logs when it has to wait, and gives up after five minutes), so instances
  started together don't race. On SQLite, `open` holds an exclusive lock on
  `<database>.lock` while it sets the file up.
- **Queries never log.** GORM's logger is off, since queries carry token hashes and email
  addresses.
- **No C SQLite in the image.** `gorm.io/driver/sqlite` imports `mattn/go-sqlite3`, but the
  store opens the pure-Go `modernc.org/sqlite` driver. The image and the README's build
  command use `CGO_ENABLED=0`, where mattn's package is an empty stub. Builds with cgo on
  (the race detector in CI) compile its C code without using it.

The store and server tests run on PostgreSQL too when `GATEHOUSE_TEST_POSTGRES` names a
database. Each test gets a schema of its own (`internal/store/storetest`), so the suite runs
in parallel:

```sh
docker run -d --rm --name gh-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=gatehouse_test -p 127.0.0.1:55432:5432 mirror.gcr.io/library/postgres:17-alpine
GATEHOUSE_TEST_POSTGRES='postgres://postgres:test@127.0.0.1:55432/gatehouse_test?sslmode=disable' go test ./internal/store/... ./internal/server/...
```

The Redis counters (`internal/server/shared.go`) are tested against miniredis. Their Lua
scripts also run on a real Redis or Valkey when `GATEHOUSE_TEST_REDIS` names one:

```sh
docker run -d --rm --name gh-redis -p 127.0.0.1:56379:6379 mirror.gcr.io/library/redis:7-alpine
GATEHOUSE_TEST_REDIS=redis://127.0.0.1:56379/0 go test ./internal/server/ -run Shared
```

- **Mail** goes through the `mail_outbox` table (`internal/store/outbox.go`,
  `internal/server/mailqueue.go`). Only the oldest row per recipient can be claimed, by a
  compare-and-set on its lease, so one recipient's mail goes out in order across instances
  without locks. Server tests that send mail run the worker (`env.startMail`); a test that
  turns mail on after `newEnv` calls it itself.

Test helpers that reach into the database (`execDB`, `countRows`) go through the store's
GORM handle, so write their SQL portably: `?` placeholders, and `?` with `true` or `false`
for booleans.

## Continuous integration and images

CI (`.github/workflows/ci.yml`) runs on every push and pull request:

- **go**: `go vet`, `gofmt`, and the tests with the race detector, once on SQLite and once
  on PostgreSQL 17.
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
