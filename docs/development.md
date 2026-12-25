# Development

[← Back to the README](../README.md)

```sh
go test ./...                       # Go tests on SQLite (server flows, store, config, keys, CIMD, client JWKS, DPoP proofs, verifier)
cd ui && npm ci && npm run dev      # Vite dev server for the UI
cd ui && npm run build              # rebuild ui/dist (commit it)
```

The Vite dev server proxies `/api`, `/theme`, `/login`, `/callback`, `/account`,
`/authorize`, `/logout`, `/device` and the other protocol endpoints to a Gatehouse running
on `http://localhost:8080`. See `ui/vite.config.ts`. `npm run typecheck` type-checks the UI. The UI build emits no inline
scripts or styles, which keeps it compatible with the CSP.

## Where the code is

| Folder | What is in it |
|---|---|
| `cmd/gatehouse` | the command line, and starting the server |
| `internal/config` | the config file: its fields, checks, presets and catalogue |
| `internal/server` | the HTTP endpoints, the UI's API, the admin API and the background workers |
| `internal/store` | the database: models, migrations and queries |
| `internal/upstream` | the providers people sign in with, a package for each kind |
| `internal/ldapdir` | reading people from LDAP and Active Directory, and checking their passwords there |
| `internal/password` | hashing passwords, and the rules for new ones |
| `internal/otp` | authenticator app codes and recovery codes |
| `internal/captcha` | checking captchas with their provider |
| `internal/limits` | rate limits and quotas, in memory and in Redis |
| `internal/clientnet` | which network a client address belongs to, for the limits |
| `internal/secretbox` | encrypting what the database keeps |
| `internal/scimfilter` | SCIM filters |
| `internal/theme` | loading themes |
| `internal/mail`, `internal/sms`, `internal/webhooks` | sending messages |
| `internal/i18n` | languages and message catalogs |
| `internal/keys`, `internal/jwks`, `internal/dpop`, `internal/cimd` | signing keys, clients' keys, DPoP proofs, client metadata documents |
| `internal/metrics`, `internal/telemetry` | metrics and tracing |
| `verifier` | the package resource servers check tokens with |
| `ui` | the pages and the admin console |

The endpoints stay together in `internal/server`: they are methods of one `Server`, which holds
the configuration, the store and the keys, and they call each other. What doesn't need a request
or the `Server` belongs in a package of its own, with its tests, and the server only calls it. None of these
packages imports `internal/server`.

### Upstream providers

`internal/upstream` says what the server needs from a provider: where to send the browser
(`LoginURL`) and who came back (`Identify`). Two optional interfaces add what only some need: `FormPoster`
(the answer is a cross-site POST) and `Revoker` (tokens are revoked when an account is
deleted). The server never asks which provider it has, only which of these it implements.

| Package | Provider |
|---|---|
| `upstream/oidc` | any OpenID Connect issuer; the ones below build on it |
| `upstream/google` | Google: OpenID Connect without `prompt=login` and `max_age` |
| `upstream/apple` | Sign in with Apple |
| `upstream/oauth2` | plain OAuth 2.0 with a user info API: GitHub, Discord, Facebook, X |
| `upstream/providers` | picks the one a configuration asks for |

A provider that follows the standards needs only a preset (`upstreamPresets` in
`internal/config/upstreams.go`, with its words in `schema.go`). One that differs gets a package and a case in
`upstream/providers`. SAML shares none of this protocol and stays in `internal/server/saml_sp.go`.

## Configuration fields

Every field of the config file has a label, a line of help and its limits, written once
next to the Go field in `internal/config`. The console's forms, and the field reference,
read them from `internal/config/catalog.json`, which `go generate ./internal/config` makes
from the doc comments and tags.

A field's doc comment is `Label: help.`: the label names the field for people, and the help
is the rest of its first paragraph, in full sentences. Anything after a blank `//` line is a
note for developers and isn't shown. Tags add what a program uses:

```go
	// Lock duration: How long the account stays locked. At most 24 hours: locks are
	// always temporary.
	Duration Duration `yaml:"duration" default:"15m" min:"1m" max:"24h"`
```

| Tag | Meaning |
|---|---|
| `default` | What leaving the field out means, when it is a fixed value. Leave it out when the loader works the default out from other settings, and say so in the help. |
| `min`, `max` | Limits the loader enforces, for numbers and durations. |
| `unit` | What a number counts: `attempts`, `requests per minute`, `bytes`. |
| `example` | A typical value, with example.com names. Never anything shaped like a secret. |
| `needs` | A top-level setting the field only works with, such as `sms`. |
| `file` | On a secret, its sibling field that reads it from a file instead. |
| `advanced` | `true` for fields most people never change: forms fold them away. |
| `docs` | A docs page and heading that explain the field: `configuration.md#account-lockout`. |

After adding or changing a field, run `go generate ./internal/config` and commit what it
writes: `catalog.json`, the English words in `ui/locales/config/en.json`, the
[field reference](config-reference.md) and the editors' [JSON Schema](config.schema.json).
The tests in `internal/config/catalogen` fail when a field has no `Label: help.` comment,
when any of those is out of date, when a tag doesn't fit its field (a `docs` heading that
doesn't exist, a limit on a string), and when a `default` tag disagrees with what the loader
does with a file that sets only the issuer.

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

The Redis counters (`internal/limits`) use only single Redis commands (no
scripts), and are tested against miniredis.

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

The script needs Go, Node 22+ and Chrome. Set `CHROME` to another Chromium's binary (for
a root container, a wrapper that adds `--no-sandbox`).

## Admin console components

The console (`ui/src/admin`) builds every view from the components in
`ui/src/admin/components`, imported from its `index.ts`. They are built with Tailwind on the
vendored shadcn/ui primitives (`ui/src/components/ui`, on Radix), whose colours, fonts and radii
read the theme's `--gh-*` tokens ([Theming](theming.md)), so themes, dark mode and the strict CSP
(no inline styles) keep working. Views import from `components`, not from `@/components/ui`,
unless they need a primitive the layer doesn't wrap. Each view calls `usePage({ title, crumbs })`
(from `context.tsx`) for the top bar's breadcrumbs and the document title, and reads the route
(`#/section/id/tab?query`, `route.ts`) with `useRoute()`.

- `PageHeader`: the view's title (its only `h1`), badges, subtitle, an avatar, and actions (one primary).
- `Tabs`: a detail page's tabs as links in the hash (`#/users/<id>/security`), with counts.
- `ListToolbar`: a list's search box, filters and result count (`count` and `noun`: "6 clients"; `note` after it).
- `FilterChips`: toggle chips for one filter (`aria-pressed`).
- `DataTable`: typed columns, a row link, an empty state and optional row selection; scrolls sideways
  rather than clipping; `numeric`, `nowrap` and `truncate` (with a title) per column; empty cells "—"
  (an empty actions column stays blank); cards at phone width, without the `hideOnPhone` columns;
  `expanded` opens a row's details in a full-width row under it.
- `Pager`: "1–50 of 1,284" with Newer and Older, for cursor paging (`useList` feeds it; on the last
  page it knows the total even when the API doesn't count).
- `EmptyState`: what a list says when nothing matches, with an action.
- `Badge`: a pill: `neutral`, `success`, `warning`, `danger`, `info` or `primary`; one size, one line; `mono` for scopes.
- `BadgeList`: pills that wrap sideways; three, then "+N" with the rest in a tooltip.
- `SourceBadge`, `StatusBadge`, `EventBadge`: configuration file or database; a status; an audit event.
- `WhenCell` and `ActorLine`: a date on one line (full date in its title), who did it on a muted line under it.
- `useFormat`: `ui/src/admin/format.ts` in the page's language: dates, counts and labels for raw values
  (auth methods, grant types, client types, sources, statuses, events, SAML NameID formats).
- `Panel`: a titled card with actions or a note; `flush` for an edge-to-edge table.
- `Facts`: key–value rows, in one to three columns.
- `Field`: a labelled input or textarea, with a hint and an error. `Hint` and `FieldError` on their own.
- `Select`: a labelled native select.
- `Toggle`: an on/off row with a switch (`role="switch"`).
- `Checkbox`: a checkbox with a label and an optional description.
- `Fieldset`: a legend over a group of controls.
- `RadioCards`: one choice of several, as cards (a radio group); an option's `code` shows its raw value (`client_secret_basic`) as small mono text under the label.
- `ListField`: a list of values with add, remove and an error per row (redirect URIs).
- `ChipsField`: tokens with remove, an input to add, and suggestions (scopes, domains).
- `SectionNav`: the sections of a long form, with error counts, marking the one in view.
- `Menu`: an Actions dropdown (DropdownMenu) with arrow keys, Esc, notes per item and danger items.
- `SidePanel` and `Split`: an aside beside a list, closable.
- `Dialog` and `DialogFooter`: a modal: titled, focus on the safe choice, Esc closes, focus returns.
- `ConfirmDialog`: an alert dialog naming the target and its consequences; danger-outline confirm.
- `TypedConfirmDialog`: for deletes; the danger-solid button waits until the ID is typed.
- `ReauthDialog`: "Confirm it's you", when an action answers `reauth_required` or `mfa_required`; `useAsyncAction` opens it.
- `SecretDialog` and `SecretOnce`: a secret shown once, with Copy and "I've saved it".
- `CopyField`: a read-only value with a Copy button.
- `ToastProvider` and `useToast`: success toasts, bottom-left, polite, 6 seconds, at most three.
- `ActionError` and `Pending`: an inline error (a sentence, the API's text in small mono under it) with
  "Sign in again" or a retry; a loading line.
- `Avatar`, `BrandMark` and `Muted`: initials in a circle; the flat logo; muted (or mono) secondary text.
- `Button`, `IconButton` and `ButtonLink`: `primary`, `secondary`, `danger`, `danger-solid` and `ghost`,
  `small` for table rows; `buttonClass` for anything else that should look like one.
- `Icon`: the console's icons (lucide), one stroke and size.
- `useAsyncAction`: busy state, the error, the reauth dialog and a success toast for one action.
- `useList`: cursor paging, filters and reload for a list; `localPage` pages a list the API returns whole.
- `useLoad`: loads a view's data and reloads it.

The pure parts (routes, paging, search ranking, typed confirmation) have no imports and
are tested with `cd ui && npm test`.
