# Administration

[← Back to the README](../README.md)

## CLI

The CLI uses the database directly, so run it next to the server (or, with PostgreSQL, anywhere that can reach the database). Use
`docker compose exec gatehouse /gatehouse ...` in Docker.

```
gatehouse serve                    run the server (the default)
gatehouse check-config             validate the config and exit; lists each problem at its field
gatehouse config explain PATH      what a config field is: its type, default, limits and options
gatehouse config schema            print a JSON Schema of the config file, for editors
gatehouse keygen ALG FILE          write a new signing key (ES256, EdDSA, RS256, PS384, ...)
gatehouse secret                   generate a client secret or admin token; prints it and its hash
gatehouse users list [QUERY]
gatehouse users invite EMAIL [NAME]
gatehouse users reset-link ID      one-time set-password link
gatehouse users reset-mfa ID       remove TOTP, recovery codes and passkeys
gatehouse users unlock ID          end a lockout and clear the account's guess counters
gatehouse users require ID [ACTION...]  required actions at the next sign-in; none clears them
gatehouse users disable ID | enable ID | delete ID
gatehouse users access ID          groups, roles (with where they come from) and organizations
gatehouse users grant-role ID ROLE [--client ID | --resource URL]
gatehouse users revoke-role ID ROLE [--client ID | --resource URL]
gatehouse users attributes ID
gatehouse users set-attribute ID NAME VALUE    JSON, or plain text; a,b,c for a string_list
gatehouse users unset-attribute ID NAME
gatehouse groups list | members NAME
gatehouse groups create NAME [--parent P] [--description D]
gatehouse groups set-parent NAME [PARENT] | delete NAME
gatehouse groups add NAME USER_ID | remove NAME USER_ID
gatehouse orgs list | show ORG
gatehouse orgs create SLUG NAME [--domains D,...] [--upstream ID]
gatehouse orgs update ORG [--name N] [--domains D,...] [--upstream ID] | delete ORG
gatehouse orgs add-member ORG USER_ID [--role owner|admin|member] [--roles R,...]
gatehouse orgs remove-member ORG USER_ID
gatehouse orgs invite ORG EMAIL [--role R] [--roles R,...] | revoke-invite ORG INVITATION_ID
gatehouse grants list [--user ID] [--client ID] [--all]
gatehouse grants revoke ID
gatehouse audit [--event NAME] [--limit N] [--json]
gatehouse webhooks list            the realm's webhooks, with pending and failed deliveries
gatehouse webhooks deliveries ID [--status pending|delivered|failed] [--limit N] [--json]
gatehouse webhooks redeliver ID DELIVERY   send a delivery again (same webhook-id)
gatehouse webhooks test ID         queue a webhook.test message
gatehouse webhooks secret          generate a webhook signing secret (whsec_...)
gatehouse mail test ADDRESS        send a test email now, through the realm's provider
gatehouse sms test NUMBER          send a test text message now (E.164, an allowed prefix)
gatehouse clients list             every client: the config file's and the database's
gatehouse clients show ID | delete ID
gatehouse clients create FILE | update ID FILE    FILE: a JSON definition, or - for stdin
gatehouse clients rotate-secret ID print a new secret (once) and keep only its hash
gatehouse resources list | show URL | create FILE | update URL FILE | delete URL | rotate-secret URL
gatehouse roles list | show NAME | create NAME FILE | update NAME FILE | delete NAME
gatehouse version
```

Flags may go anywhere on the line, before or after the arguments. Everything after `--` is
an argument, even if it starts with `-`. IDs made by older versions can start with `-`;
the commands take such an ID as it is, but `--` always works, and a value that is not an ID
(a name or a query, say) that starts with `-` needs it:

```
gatehouse users disable -- -Xq3...
gatehouse users invite ops@example.com -- "-ops team-"
```

New IDs never start with `-`.

With [realms](configuration.md#realms), `users`, `groups`, `orgs`, `grants`, `audit`, `webhooks`, `clients`, `resources` and `roles` act on one realm. Pass
`--realm ID`; it may be left out only when the config has one realm. `check-config` lists
every realm.

```
gatehouse users list --realm acme
gatehouse users invite ops@acme.example --realm acme
```

## Admin API

The paths are under the issuer. With realms, each realm has its own admin API under its own
issuer, which sees only that realm's users, grants and audit log. A call is authorized one
of two ways, and the same handlers serve both:

- **The admin token**: `Authorization: Bearer <admin token>`, where the token is the one
  whose hash is `admin.token_hash` (the realm's `admin` token or the top-level one). The
  token may do everything.
- **A console session**: a browser signed in to the [admin console](#admin-console), with
  the session's CSRF token in `X-CSRF-Token`. The caller may do what their console level
  allows (the **Level** column: **V**iewer, **O**perator, **A**dmin), and the calls marked
  **fresh** need a sign-in within the console's `reauth_window` (else `401
  reauth_required`, with a `login_url` to confirm it's them).

| Method and path | Level | |
|---|---|---|
| `GET /admin/api/v1/users?q=&status=&upstream=&limit=&cursor=` | V | A page of users, newest first: `{"users", "next_cursor", "total"}` ([shape](#users)). `q` matches a user ID or provider subject exactly, or part of an email address or name; `status` is `active`, `disabled`, `locked` or `unverified`; `upstream` a provider ID (`local` for password sign-ups); `limit` 1 to 200 (default 50); `cursor` the previous page's `next_cursor`. `total` counts every user the filters match. `400 invalid_cursor` or `invalid_status`. |
| `POST /admin/api/v1/users` | O | `{"email", "name"}`: invite. Returns `user`, `link`, `emailed` (the invitation is queued to be emailed). |
| `GET /admin/api/v1/users/{id}` | V | The user, their `sessions` and active `grants`, their own `console` level, `security` (lockout, factors), `passkeys`, linked `identities`, `organizations` and, for an account a directory or SCIM manages, `directory` ([shape](#one-user)). |
| `PATCH /admin/api/v1/users/{id}` | A | `{"name", "email", "email_verified"}` (any of them): edit the profile. A new address is unconfirmed unless `email_verified` is `true`. Returns the user. `400 invalid_name` or `invalid_email`, `409 email_taken` (another account of the realm has the address confirmed, or a password with it). Audited as `user_updated` (with the `fields` changed), and `email_changed` / `email_verified` when those change. |
| `DELETE /admin/api/v1/users/{id}/passkeys/{passkey}` | O, fresh | Remove a passkey. `204`; `404`; `409 last_sign_in_method` when it is the user's last way to sign in (the account page's rule). Audited as `passkey_removed`. |
| `DELETE /admin/api/v1/users/{id}/identities/{identity}` | O, fresh | Unlink a provider sign-in. `204`; `404`; `409 directory_account` (an LDAP directory's account isn't unlinked) or `last_sign_in_method` (a provider no longer configured can always go). Audited as `identity_unlinked`. |
| `POST /admin/api/v1/users/{id}/sessions/revoke` | O | `{"grants": false}`: end every session of the user (each client is sent a back-channel logout), and with `"grants": true` revoke every app's access too (refresh tokens stop working, remembered consents are forgotten). `200 {"sessions": int, "grants": int}`, the counts ended. Audited as `sessions_revoked` and `grants_revoked`. |
| `DELETE /admin/api/v1/users/{id}` | A, fresh | Delete a user. |
| `POST /admin/api/v1/users/{id}/reset-link` | O, fresh | Returns `{"link"}`. |
| `POST /admin/api/v1/users/{id}/reset-mfa` | O, fresh | Remove second factors and passkeys. |
| `POST /admin/api/v1/users/{id}/disable` | O | Disable a user. Their refreshes then fail. |
| `POST /admin/api/v1/users/{id}/enable` | O | Enable a user. |
| `POST /admin/api/v1/users/{id}/unlock` | O | End the account's [lockout](configuration.md#account-lockout) and clear its guess counters (the per-network pauses too). `204`, or `404` for an unknown user. |
| `PUT /admin/api/v1/users/{id}/required-actions` | O | `{"actions": [...]}`: what the user must do at their next sign-in, replacing the list (`[]` clears it): `verify_email`, `update_password`, `configure_totp`, `configure_mfa`, `update_profile`, `accept_terms` (asks for the current terms again). `204`; `400 invalid_action`. See [Required actions](accounts.md#required-actions). |
| `DELETE /admin/api/v1/users/{id}/sessions/{session}` | O | End one of the user's sessions. `204`. |
| `POST /admin/api/v1/users/{id}/impersonate` | O, fresh | `{"reason"}`: [sign in as the user](#impersonation). Console only. |
| `GET /admin/api/v1/grants?user_id=&client_id=&all=true` | V | Grants, most recently used first (`all=true`: revoked and expired too), each with `user_email`, `user_name`, `client_name` and `active` ([shape](#grants)). |
| `POST /admin/api/v1/grants/{id}/revoke` | O | Revoke a grant. |
| `GET /admin/api/v1/audit?event=&user_id=&client_id=&ip=&since=&until=&before=&limit=` | V | Audit events, newest first: up to `limit` (at most 1000, default 100), filtered by `event`, `user_id`, `client_id` and `ip` (exact), at or after `since` and before `until` (unix seconds), and older than the event ID `before`. `{"events", "next_before"}`: `next_before` is the `before` of the next page (`0` after the last). `400` for a time or ID that isn't a number. |
| `GET /admin/api/v1/audit/events` | V | Every audit event name Gatehouse writes, sorted, for a picker: `{"events": [{"name", "webhook_type"}]}` (`webhook_type` is the [webhook](observability.md#webhooks) event it is sent as, or `""`). |
| `GET /admin/api/v1/attributes` | V | The realm's [attribute definitions](configuration.md#custom-user-attributes): `{"attributes": [{"name", "type", "label", "description", "user_editable", "required_at_signup", "pattern", "max_length", "max_items"}]}` (`type` is `string`, `bool`, `int` or `string_list`). |
| `GET /admin/api/v1/stats` | V | The dashboard: `counts` (users, disabled users, live sessions and grants, groups, organizations), how many clients, resources and roles, the outboxes' backlog, each webhook's pending and failed deliveries, the latest audit events, runtime definitions left out (`problems`), and from the audit log over the last 24 hours `logins_24h` (completed sign-ins; each starts a session), `active_users_24h` (the users who signed in) and `failed_logins_24h` ([shape](#dashboard)), and the running `instances` with whether they run different configurations or versions. |
| `GET /admin/api/v1/instances` | V | The instances sharing the database, seen in the last 2 minutes, each with its host name, version and config file's hash, and whether they run more than one configuration (`config_drift`) or version (`version_drift`) ([shape](#instances)). |
| `GET /admin/api/v1/settings` | V | The realm's settings, one per top-level key ([shape](#settings)), and `yaml`: the configuration as loaded, with every secret, hash, key and password replaced by `[redacted]`. |
| `GET /admin/api/v1/settings/schema` | V | The shape of each top-level setting, from the config types, for the Settings page's forms: `{"settings": [field]}` ([shape](#settings)). Each field carries its words from the [field catalogue](development.md#configuration-fields): `label`, `help`, and where they apply `default`, `min`, `max`, `unit`, `example`, `needs`, `file`, `advanced`, `docs`, and `options` (`{value, label, help}`) for a fixed set of values. |
| `GET /admin/api/v1/settings/words?locale=` | V | The fields' and options' words in one language, `{"locale", "words"}`: the asked language (or the page's, from `X-Gatehouse-Locale`) matched to the offered ones, else the default; English where a word isn't translated ([keys](localization.md#the-configurations-words)). |
| `GET /admin/api/v1/features` | V | The realm's features, worked out from its configuration: what is on, the setting behind each, and the change that switches it ([shape](#features)). |
| `POST /admin/api/v1/settings/preview` | A, fresh | `{"key", "at", "yaml", "hash"}`: what a change would do to the config file, without making it. `200 {"diff", "problem", "problems", "restart"}`: a unified diff (empty: the file stays as it is), why the server wouldn't load the file with it (if it wouldn't), the same field by field, and whether the setting waits for a restart. Refused as `PUT` refuses. |
| `PUT /admin/api/v1/settings` | A, fresh | The same body: make the change. The file is saved (with a backup, as `gatehouse config` saves it) and reloaded at once, unless the setting needs a restart. `200 {"changed", "hash", "restart_required"}`. `409 stale` when the file changed since `hash` was read; `400 invalid_definition` (the server wouldn't load it; `problems` says why, field by field), `invalid_yaml`, `invalid_scope` or `secret_value`; `409 managed_elsewhere` (`clients`, `resources`, `roles`: their own calls) or `config_file` (the value comes from the environment or a file, or is shared through YAML anchors); `403 no_config_file`; `500 not_applied` (saved, but the reload failed: the log says why). Audited as `settings_changed`. |
| `GET /admin/api/v1/webhooks` | V | The realm's [webhooks](observability.md#webhooks) (`id`, `url`, `events`, `include_pii`; never the secret), with how many deliveries are `pending` and how many of the last week's `failed`. |
| `GET /admin/api/v1/webhooks/{id}/deliveries?status=&limit=&payload=true` | V | The delivery log, newest first (up to 1000, default 100): `id`, `msg_id`, `event_type`, `status` (`pending`, `delivered`, `failed`), `attempts`, `last_status`, `last_error`, `next_at`, `delivered_at`, and with `payload=true` the body sent. |
| `POST /admin/api/v1/webhooks/{id}/deliveries/{delivery}/redeliver` | O | Send a delivery again now, with the same `webhook-id`, retried for the webhook's `retry_for`. `204`. |
| `POST /admin/api/v1/webhooks/{id}/test` | O | Queue a `webhook.test` message. `202 {"msg_id"}`. |
| `POST /admin/api/v1/mail/test` | A | `{"to"}`: send a test email to that address now, through the realm's provider (not the mail outbox). `200 {"provider", "failure"}`: `failure` is the provider's answer when it refused the message. `400 bad_recipient`, `409 not_configured` (no email), `429 rate_limited` (10 an hour and 50 a day per realm). Audited as `mail_test_sent` or `mail_test_failed` (with the reason). |
| `POST /admin/api/v1/sms/test` | A | The same for a text message, to an E.164 number under `sms.allowed_prefixes`; it also counts towards the number's limits and the realm's `daily_cap`. Twilio Verify sends its own message, with a code. Audited as `sms_test_sent` or `sms_test_failed`, the number masked. |
| `GET /admin/api/v1/saml` | V | The realm's [SAML](saml.md) identity provider (`enabled`, `entity_id`, `metadata_url`) and `service_providers` (`entity_id`, `name`, `acs_urls`, `metadata`, `name_id_format`, `attributes` and the signing, encryption and IdP-initiated options). Read-only. |

Errors are JSON `{"error", "error_description"}`: `400` for a bad value (`invalid_name`,
`unknown_role`, `invalid_attribute`, `invalid_definition`, ...), `401 unauthorized` (a
wrong token), `401 login_required` or `reauth_required` and `403 forbidden`,
`mfa_required` or `csrf` (a console session), `404 not_found`, and `409` for `conflict`
(the name or slug is taken), `cycle`, `too_deep`, `has_children`, `configured_group`,
`configured_entity`, `domain_taken` and `last_owner`. Every change is audited, with who
made it: `"by": "admin"` for the token, `"admin:<user ID>"` for a console user.

### Groups, roles and attributes

See [groups](configuration.md#groups), [roles](configuration.md#roles-and-access-rules) and
[attributes](configuration.md#custom-user-attributes).

| Method and path | Level | |
|---|---|---|
| `GET /admin/api/v1/groups` | V | Every group, configured (`"source": "config"`) and in the database (`"database"`), with its `path`. |
| `POST /admin/api/v1/groups` | A | `{"name", "description", "parent"}`: create a database group. `201`. |
| `GET /admin/api/v1/groups/{name}` | V | A group, with its `members` for a database group. |
| `PATCH /admin/api/v1/groups/{name}` | A | `{"description", "parent"}` (either; `"parent": ""` makes it top-level). |
| `DELETE /admin/api/v1/groups/{name}` | A | Delete a group without subgroups; its memberships go with it. |
| `POST /admin/api/v1/groups/{name}/members` | O | `{"user_id"}`: add a member. `204`. |
| `DELETE /admin/api/v1/groups/{name}/members/{user}` | O | Remove a member. |
| `GET /admin/api/v1/users/{id}/access` | V | The user's `groups` (inherited ones too), `paths`, realm `roles`, `assigned` roles, each client's and resource's roles (`clients`), and `organizations`. |
| `POST /admin/api/v1/users/{id}/roles` | A, fresh | `{"role", "client_id"}` or `{"role", "resource"}` or `{"role"}` (a realm role): assign a role. The role must be configured. |
| `DELETE /admin/api/v1/users/{id}/roles/{role}?client_id=&resource=` | A, fresh | Remove an assignment. |
| `GET /admin/api/v1/users/{id}/attributes` | V | `{"attributes": {"name": value, ...}}`. |
| `PATCH /admin/api/v1/users/{id}/attributes` | A | `{"attributes": {...}}`: set the values given; `null` removes one. Returns the attributes. |

### Directories and SCIM

See [Directories](directory.md).

| Method and path | Level | |
|---|---|---|
| `GET /admin/api/v1/directories` | V | Each LDAP directory and its last sync: when, the outcome and error, the counts, whether one is running and when the next is due ([shape](#directories)). |
| `POST /admin/api/v1/directories/{id}/sync` | O | Run a directory's sync now: `200 {"entries", "users", "disabled", "enabled"}` (entries found, linked accounts checked, accounts disabled and enabled again), `404`, `409 running`, `502 sync_failed` (with `error_description`). |
| `GET /admin/api/v1/scim` | V | The SCIM endpoint and settings, and each client with the users and groups it created ([shape](#scim)). `404` when SCIM is off. |

Directory accounts have no Gatehouse password: `POST /admin/api/v1/users/{id}/reset-link`
answers `409 directory_account`, and for SCIM-provisioned accounts `409 provisioned_account`
(unless `scim.local_passwords` is on).

### Organizations

See [Organizations](organizations.md). `{org}` is an organization's ID or slug.

| Method and path | Level | |
|---|---|---|
| `GET /admin/api/v1/organizations` | V | List organizations. |
| `POST /admin/api/v1/organizations` | A | `{"name", "slug", "domains", "upstream"}`. `201` with the organization. |
| `GET /admin/api/v1/organizations/{org}` | V | The organization, its `members` (each with `joined_at`) and pending `invitations`, and `custom_roles`: the organization roles configured to choose from. |
| `PATCH /admin/api/v1/organizations/{org}` | A | `{"name", "domains", "upstream"}` (any of them). |
| `DELETE /admin/api/v1/organizations/{org}` | A, fresh | Delete it, with its memberships and invitations. Grants for it stop refreshing. |
| `PUT /admin/api/v1/organizations/{org}/members/{user}` | A | `{"role", "roles"}`: add a member or change their roles. |
| `DELETE /admin/api/v1/organizations/{org}/members/{user}` | A | Remove a member. |
| `POST /admin/api/v1/organizations/{org}/invitations` | A | `{"email", "role", "roles"}`: invite. `201` with `invitation`, `link` and `emailed`. |
| `DELETE /admin/api/v1/organizations/{org}/invitations/{id}` | A | Revoke an invitation. |

### Clients, resources and roles

Clients, resources and realm roles can be added, changed and deleted here, in the console
and with the CLI. Where a change goes depends on `admin.runtime_config`:

| `admin.runtime_config` | New entries | Entries in the config file | Entries in the database |
|---|---|---|---|
| not set (the default) | Written to the config file | Changed in the file | Still used, and changed there, until `gatehouse config adopt` moves them into the file |
| `true` | Kept in the database | Read-only here (`409 configured_entity`) | Changed there |
| `false` | Written to the config file | Changed in the file | Ignored |

A change to the file is written the way `gatehouse config` writes it: its comments and
`${NAME}` references stay, a value that comes from `${NAME}`, a `_file` or a YAML anchor isn't
overwritten (`409 config_file`), the file must still load, and the earlier file is kept
beside it as a backup. The server then applies the change at once (see
[Reloading](configuration.md#reloading)). If the file can't be written, for example because it
is mounted read-only, the change fails and nothing is changed. Entries are listed with
`"source": "config"` or `"source": "database"`, and a database entry can't take a name the
file uses.

`gatehouse config adopt` moves every realm's database entries into the file: each realm's go
in its own `realms` entry, and secrets go in as their hashes. If `admin.runtime_config` isn't
set, it then sets it to `false`. `--dry-run` prints the file as it would be and changes
nothing. Run it once after upgrading.

A definition is the config file's entry, as JSON: the same keys (`client_id`,
`redirect_uris`, `access`, `token_endpoint_auth_method`, ... for a client; `url`, `name`,
`access`, `introspection`, ... for a resource; `emails`, `groups`, `includes`, ... for a
role) and the same checks as loading the file, so a definition that wouldn't load is
refused (`400 invalid_definition`, with what is wrong in `error_description`). Unknown keys
are refused too, as are `secret_hash` and `secret_file`: secrets are made by Gatehouse.

| Method and path | Level | |
|---|---|---|
| `GET /admin/api/v1/clients` | V | Every client: `client_id`, `name`, `public`, `redirect_uris`, `first_party`, and `source`, `spec` (its definition), `has_secret`, `created_at`/`updated_at` and `created_by`/`updated_by` (runtime ones), `problem` for one left out, and `active_grants` (grants neither revoked nor expired). |
| `POST /admin/api/v1/clients` | A, fresh | A definition: add a client. `201 {"entity", "secret"}`. |
| `GET /admin/api/v1/clients/{id}` | V | One client: the list's fields and `active_grants` ([shape](#one-client)). |
| `PUT /admin/api/v1/clients/{id}` | A, fresh | Replace a client's definition. Its secret is kept. |
| `DELETE /admin/api/v1/clients/{id}` | A, fresh | Delete a client. Its grants stop refreshing. |
| `POST /admin/api/v1/clients/{id}/secret` | A, fresh | A new secret, returned once; the old one stops working at once. |
| `GET /admin/api/v1/resources` | V | Every resource, as for clients. |
| `POST /admin/api/v1/resources` | A, fresh | Add a resource. |
| `GET`, `PUT`, `DELETE /admin/api/v1/resource?url=` | V / A, fresh | One resource, by its URL (a query parameter, as URLs don't fit in a path). |
| `POST /admin/api/v1/resource/secret?url=` | A, fresh | A new introspection secret for a resource that uses [introspection](configuration.md#resources). |
| `GET /admin/api/v1/roles` | V | Every realm role. |
| `GET`, `POST`, `PUT`, `DELETE /admin/api/v1/roles/{name}` | V / A, fresh | One role: show, add (`201`), replace or delete. Roles may include the file's roles and each other. |

**Secrets.** A client that authenticates with `client_secret_basic` or `client_secret_post`,
and a resource with `introspection`, get a secret when they are created: it is in the
response that one time, and only its hash is kept (in the file, as `secret_hash`). Copy it
then, or make a new one later. A client in the file that names no
`token_endpoint_auth_method` keeps its secret when it is changed. A new secret for a client in
the file that has a `secret_file` replaces the `secret_file` with a `secret_hash`.

**Taking effect.** A change to the file is applied at once by the server that made it, and by
other instances as soon as they see the file change (each watches its own copy). A change to
the database is in use on the instance that made it at once, and on every
other instance within a couple of seconds: each keeps a version number of the realm's
runtime entries in the database and checks it every 2 seconds, and with [Redis](configuration.md#redis)
a change is also announced on `<key_prefix>config:<realm>`, so the others reload straight
away. Two admins changing entries at once can't overwrite each other: a change is checked
against the entries it read and retried. A change is refused when the entry itself doesn't
pass the checks, or when it would break another one (deleting a resource a runtime client
names, or a role another includes). When a runtime entry stops fitting anyway (the config
file changed under it), Gatehouse leaves just that entry out, logs why, and lists it in the
dashboard's `problems` until it is fixed or deleted.

Every change is audited (`client_created`, `client_updated`, `client_deleted`,
`client_secret_rotated`, and the same for `resource_*` and `role_created`/`updated`/`deleted`)
and sent to [webhooks](observability.md#webhooks) as `client.created`, `resource.updated`,
`role.deleted`, and so on. The CLI does the same with `gatehouse clients|resources|roles`.
A server embedded without a config file to write to keeps the old behaviour:
`admin.runtime_config: false` makes the API refuse changes (`403 runtime_config_disabled`).

**Not upstreams or realms.** Upstreams hold a client secret Gatehouse must send to the
provider, so it would have to keep it decryptable in the database, where every other
secret is a hash; and a realm needs its routes, signing keys and cookies set up when the
server starts, and routes can't be taken away from a running server. Both stay in the
config file.

### Response shapes

The pages the console builds from, with each field's JSON type. Times are unix seconds
(`0`, or the field left out, for none). A field marked `?` is left out when empty.

#### Users

`GET /admin/api/v1/users`:

```
{
  "users": [{
    "id": string, "realm": string, "upstream": string, "upstream_sub": string,
    "email": string, "email_verified": bool, "name": string, "picture"?: string,
    "created_at": int, "last_login_at": int, "disabled": bool, "locale"?: string,
    "phone"?: string, "phone_verified"?: bool, "required_actions"?: [string],
    "terms_version"?: string, "terms_accepted_at"?: int,
    "mfa": {"totp": bool, "passkeys": int, "phone": bool},   // phone: a verified number
    "locked_until": int                                       // 0: not locked
  }],
  "next_cursor": string,   // "" after the last page
  "total": int,            // users matching the filters
  "upstreams": [{"id": string, "name": string, "kind": "upstream" | "ldap"}]   // for the upstream filter
}
```

Pages are keyed by creation time and ID, so paging never lists a user twice or skips one;
a user created while paging may show up on a later page only if made in the same second
as the page's last user.

#### One user

`GET /admin/api/v1/users/{id}`:

```
{
  "user": User,                      // as in the list, without mfa and locked_until
  "console": string,                 // their own console level: "", "viewer", "operator", "admin"
  "sessions": [{"id": string, "upstream": string, "auth_time": int, "created_at": int,
                "last_seen_at": int, "expires_at": int, "user_agent": string, "ip": string,
                "amr": string, "impersonator_id"?: string}],   // id: for DELETE .../sessions/{id}
  "grants": [Grant],                 // active ones (see Grants, without the added fields)
  "security": {
    "locked_until": int, "failed_attempts": int,   // wrong passwords and codes in the lockout window
    "has_password": bool, "email_sign_in": bool,
    "password_owner"?: string,       // "directory_account" or "provisioned_account"
    "totp": bool, "phone": string, "phone_verified": bool,
    "recovery_codes_left": int, "passkeys": int,
    "sign_in_methods": int           // removing the last is refused
  },
  "passkeys": [{"id": string, "name": string, "created_at": int, "last_used_at": int}],
  "identities": [{"id": string, "upstream": string, "provider": string, "subject": string,
                  "email": string, "linked_at": int, "last_login_at": int,
                  "directory": bool,     // an LDAP directory's account: can't be unlinked
                  "configured": bool}],  // false: the provider is gone, it counts for nothing
  "organizations": [{"id": string, "slug": string, "name": string,
                     "role": string,     // owner, admin or member
                     "roles": [string],  // custom organization roles
                     "joined_at": int}],
  "directory"?: {"kind": "ldap" | "scim", "id": string}   // who manages the account
}
```

#### Grants

`GET /admin/api/v1/grants`:

```
{"grants": [{
  "id": string, "client_id": string, "user_id": string, "resource": string,
  "scopes": [string], "auth_time": int, "created_at": int, "last_used_at": int,
  "expires_at": int, "revoked_at"?: int, "revoked_reason"?: string,
  "org_id"?: string, "amr"?: string,
  "user_email": string, "user_name": string, "client_name": string,
  "active": bool                    // neither revoked nor expired
}]}
```

#### One client

`GET /admin/api/v1/clients/{id}` (the list's items have the same fields):

```
{
  "client_id": string, "name": string, "public": bool, "redirect_uris": [string],
  "first_party": bool,
  "kind": "client", "source": "config" | "database",
  "spec": object,                   // the definition, in the config file's shape
  "has_secret": bool, "created_at"?: int, "updated_at"?: int,
  "created_by"?: string, "updated_by"?: string, "problem"?: string,
  "active_grants": int
}
```

#### Audit log

`GET /admin/api/v1/audit`:

```
{
  "events": [{"id": int, "realm"?: string, "ts": int, "event": string,
              "client_id"?: string, "user_id"?: string, "resource"?: string,
              "grant_id"?: string, "ip"?: string,
              "detail"?: object}],  // each event's own particulars; "by" names who made a change
  "next_before": int                // the before of the next page, 0 after the last
}
```

#### Dashboard

`GET /admin/api/v1/stats`:

```
{
  "counts": {"users": int, "disabled_users": int, "active_sessions": int,
             "active_grants": int, "groups": int, "organizations": int},
  "clients": int, "resources": int, "roles": int,
  "outboxes": [{"queue": "mail" | "backchannel" | "webhook", "pending": int, "oldest_age_seconds": int}],
  "webhooks": [{"id": string, "pending": int, "failed": int}],
  "recent_audit": [AuditEvent],     // the latest 10
  "problems": [{"kind": string, "name": string, "problem": string}],
  "logins_24h": int, "active_users_24h": int, "failed_logins_24h": int,
  "instances": InstanceSummary      // see Instances
}
```

#### Instances

Each running `gatehouse serve` records itself in the database when it starts, every 30
seconds, and at once when a reload applies another config file; it removes itself when it
stops. An instance counts as live when it was seen in the last 2 minutes; one that stopped
without saying so (killed, its host gone) drops out then, and its row is deleted a day
later. Instances are per process: one serving several realms is one instance, and every
realm's console lists the same ones.

An instance's configuration is the SHA-256 of its config file's bytes as it last applied
them (the hash the reloader computes to notice a change). Two instances whose files differ in
any byte, a comment included, count as running different configurations; secrets read from
other files (`secret_file`, `${VAR}`) are not part of it. A change that doesn't apply (it
doesn't load, or needs a restart) leaves the hash of the configuration still running.

`GET /admin/api/v1/instances`:

```
{
  "live": int,
  "config_drift": bool,             // the live instances run more than one config file
  "version_drift": bool,            // ... more than one version
  "configs": [InstanceGroup],       // by config hash, most instances first
  "versions": [InstanceGroup],      // by version, most instances first
  "instances": [{
    "id": string,                   // random, chosen when the process starts
    "hostname": string, "version": string,
    "config_hash": string,          // hex SHA-256 of the config file
    "started_at": int, "seen_at": int,
    "current": bool                 // the instance that answered this request
  }]                                // first started first
}

InstanceGroup: {"value": string,    // the config hash, or the version
                "instances": int, "hostnames": [string], "current": bool}
```

The dashboard's `instances` is the same without the list. The console's dashboard warns when
the live instances run different configurations (with each one's short hash, how many
instances run it and on which hosts) or versions, and lists the instances when there is
more than one. The `gatehouse_instances_config_hashes` metric is the number of distinct
configurations ([Observability](observability.md)).

#### Directories

`GET /admin/api/v1/directories` (a JSON array):

```
[{
  "id": string, "name": string, "url": string,
  "sync_interval"?: string,          // "1h0m0s"
  "sync_interval_seconds": int,      // 0: no periodic sync, only on demand
  "mapped_groups": [string],
  "users": int,                      // accounts linked to the directory
  "sync": {
    "name": string, "last_run_at"?: int, "last_result"?: "ok" | "failed",
    "last_error"?: string, "running": bool,
    "last"?: {"entries": int, "users": int, "disabled": int, "enabled": int},
    "next_run_at"?: int
  }
}]
```

`last` is what the last run did; a run that failed part-way reports what it did up to
there, and one that failed before changing anything has none.

#### SCIM

`GET /admin/api/v1/scim`:

```
{
  "endpoint": string, "delete": "disable" | "delete",
  "trust_email": bool, "link_upstream"?: string, "local_passwords": bool,
  "attributes": {string: string},    // Gatehouse attribute -> SCIM attribute
  "clients": [{"id": string, "users": int, "groups": int, "disabled_users": int,
               "last_activity_at": int}]   // never a token or its hash
}
```

## Admin console

The console is a web UI for the admin API at `<issuer>/admin/`. It is part of the same UI
bundle as the sign-in pages, under the same strict Content Security Policy. Admins sign in
there with their own account in the realm (any sign-in method), and get a level from the
first rule in `admin.console` that matches them:

```yaml
admin:
  console:
    access: {groups: [it-admins]}          # admin: everything, including clients and roles
    operators: {groups: [support]}         # operator: the support work
    viewers: {domains: [example.com]}      # viewer: reads everything, changes nothing
    # require_mfa: true                    # default: only sessions with a second factor or a passkey
    # reauth_window: 10m                   # default account.reauth_window
```

| Level | May |
|---|---|
| Viewer | See the dashboard, users (with their sessions, grants, groups, roles and attributes), groups, organizations, clients, resources, roles, webhooks and their deliveries, the audit log, and the settings (redacted). |
| Operator | Also invite, disable and enable users, unlock them, reset their second factors, remove their passkeys and linked sign-ins, make reset links, end their sessions, revoke grants, add and remove group members, send webhook deliveries again and send test events, and (with permission) [sign in as a user](#impersonation). |
| Admin | Also edit users' names and addresses, create, change and delete groups, organizations and their members, attributes, role assignments, users, runtime clients, resources and roles, and the [settings](#settings). |

The console is on when any of the three rules is set (a rule can't be `any_user`). A
realm's own `admin.console` applies to that realm; otherwise the top-level one does, read
in each realm against that realm's users.

**Sign-in.** `/admin/login` starts a normal sign-in and comes back to the console. With
`require_mfa` (the default), only a session signed in with a second factor or a passkey is
let in; a sign-in through an upstream provider doesn't count, because Gatehouse can't see
the provider's factors. Use a passkey or a password with a second factor, or set
`require_mfa: false` if the provider enforces MFA itself. The changes marked **fresh** in
the tables above (deleting users, reset links and second factors, removing passkeys and linked sign-ins, role assignments,
clients, resources and roles, impersonation) also need a sign-in within `reauth_window`; the
console asks to confirm it's you when one is older.

**Pages.** A dashboard (counts, outboxes, webhooks, definitions left out, recent
activity, and a warning when the instances sharing the database run different
configurations or versions); users (search, details, every operator and admin action above); groups;
organizations (members, roles, invitations); clients, resources and roles (the config
file's read-only, runtime ones edited as JSON, secrets shown once); webhooks (deliveries,
send again, test); the audit log (filter by event or user, page back through it); the
settings and the features (see below). The console is in the same languages as the rest of the UI. With
realms, the realm picker in the sidebar opens another realm's console (signed in there on
its own).

The console's calls are the admin API's, made with the session cookie and its CSRF token
(`GET /admin/api/v1/console/session` hands out the token, the user and their level, to the
console's own page only). The admin token isn't needed for the console, and `admin` routes
work with the console alone: an admin token is optional once the console is configured.

### Settings

The Settings page shows each top-level setting of the realm by topic (sign-in, security,
email and SMS, applications, directory, operations, server), with its name, what it's for,
its values at a glance and where they come from; **Show YAML** shows the file's text for it
and what the realm ends up with (the defaults filled in). It opens on the settings the file
sets (**Configured**); **All** adds the ones left at their defaults. The badges:

| Badge | The value |
|---|---|
| This realm | Set in the realm's entry of `realms`, over the value every realm shares. |
| Inherited | Set at the top level of the file, for every realm that doesn't set its own. |
| Server-wide | One of the server's own settings (`listen`, `database`, `redis`, ...), the same for every realm. |
| In the file | Set in a file without `realms`. |
| Default | Not in the file: the defaults apply. |

Admins change a setting there when the server was started with a config file: **Edit**
(or **Set up**, for one left at its defaults) opens it in a side panel, where they edit
what goes under the key (only that), and for a setting a realm may set on its own, choose
whether the change is the realm's or every realm's. A setting is edited as a **form** made
from its type (switches, numbers, durations, choices of the values the code accepts, lists
of values, nested sections), or as its **YAML**; the form opens first when it can show the
whole setting. The form shows every field the setting has, each with its name and a line on
what it does (from the [field catalogue](development.md#configuration-fields), in the page's
language), its key in the file, and under it what applies when it's left out, its limits
and unit, the setting it needs and a link to its documentation. Fields most setups leave
alone fold under **Advanced** (open when one of them is set). A field the file sets is
marked **Changed** when it differs from the default, and **Reset** takes it out of the
file again, so saving writes only what you set; resetting every field takes the setting out
of the file. A fixed set of values shows as cards, each saying what it does. A secret is
one control for its three forms: the value in the file (never shown; set it with
`gatehouse config set-secret`), an environment variable (`${NAME}`), or a file on the
server (its `_file` field). Lists of sections (`upstreams`, `webhooks`, ...) show as cards,
one per item, opened to edit its fields; **Add** starts one from the list's presets or
kinds (GitHub, GitLab, OpenID Connect, SAML, ...) or empty. Mappings, and YAML the
form can't read (anchors, tags, text over several lines), are edited as YAML. Each change is checked as it's
made: the panel says whether the server would load the file with it (and why not, if it
wouldn't), with the change to the file as a diff under **Show the change to the config
file**; **Save** writes it once the check passes. When the server wouldn't load it, each
problem is shown under its field, in the page's language: an unknown key (with the field it
most likely meant), a value of the wrong kind, a value outside the field's options or
limits; other problems keep the server's English sentence.
Only what changed is written: the rest of the file, its comments, spacing and quotes stay
as they were. A backup is kept beside it, and the change is applied at once, except for
`listen`, `data_dir`, `database`, `secret_key_file`, `metrics` and `telemetry`, which
wait for a restart ([reloading](configuration.md#reloading)). Saving needs a recent
sign-in, like the other **fresh** changes.

**Send a test**, on `smtp`, `sendgrid`, `twilio_email` and `sms` once they are set (admins),
sends a message now to an address or number you type, and shows the provider's answer: that
it took the message, or why it didn't. The same is `gatehouse mail test ADDRESS` and
`gatehouse sms test NUMBER`, which send from the CLI with the config file's settings.

Secrets are shown as `[redacted]`, and left as they are when they stay so; a new one isn't
typed into the page but put in a file (`client_secret_file`), read from the environment
(`${NAME}`) or set with `gatehouse config set-secret`. A value written as an environment variable reference stays a reference.
Settings shared through YAML anchors, and `clients`, `resources` and `roles` (on their own
pages), aren't changed here. Two admins changing the file at once can't overwrite each
other: a change made against a file that has changed since is refused (`stale`), and the page
asks to reload.

The `GET /admin/api/v1/settings` answer:

```json
{
  "realm": "acme",
  "realms": [{"id": "default", "issuer": "https://id.example.com", "console": "https://id.example.com/admin/"},
             {"id": "acme", "issuer": "https://id.example.com/acme", "console": "https://id.example.com/acme/admin/"}],
  "editable": true,
  "multi": true,
  "hash": "9f2c...",
  "settings": [
    {"key": "lockout", "scope": "shared", "source": "realm",
     "realm_yaml": "max_failures: 3\n", "top_yaml": "max_failures: 7\n", "effective": "max_failures: 3\nwindow: 15m0s\n..."},
    {"key": "listen", "scope": "server", "source": "top", "top_yaml": ":8080\n", "effective": ":8080\n", "restart": true},
    {"key": "clients", "scope": "realm", "source": "realm", "realm_yaml": "...", "effective": "...", "locked": "elsewhere"}
  ],
  "yaml": "..."
}
```

`scope` is `server` (the server's own), `realm` (each realm's: `issuer`, `clients`, ...) or
`shared`; `source` is where the realm's value comes from (`realm`, `top` or `default`);
`locked` says why it isn't changed here (`elsewhere`, `anchors`). A change's `at` is `top`
or `realm` (a file with `realms` only); `hash` is the answer's.

`GET /admin/api/v1/settings/schema` gives each top-level setting's shape, made from the
config types:

```json
{"settings": [
  {"name": "listen", "kind": "string", "restart": true},
  {"name": "local", "kind": "object", "fields": [
    {"name": "enabled", "kind": "bool"},
    {"name": "signup", "kind": "string", "enum": ["invite", "domains", "open"]},
    {"name": "signup_domains", "kind": "list", "item": {"kind": "string"}},
    {"name": "lockout", "kind": "duration"}
  ]},
  {"name": "roles", "kind": "map", "value": {"kind": "object", "fields": [...]}},
  {"name": "sendgrid", "kind": "object", "fields": [{"name": "api_key", "kind": "string", "secret": true}, ...]}
]}
```

`kind` is `string`, `int`, `float`, `bool`, `duration`, `list` (with its `item`), `map`
(string keys, with its `value`), `object` (with its `fields`, in the type's order) or `any`
(a value of no fixed shape). `enum` lists the values the code accepts, where it has a fixed
set; `secret` marks a secret (shown as `[redacted]`, never typed in); `restart`, a setting
applied when the server restarts; `unset`, on a list, what leaving the list out means where
that isn't an empty list (`signing.algorithms`: every algorithm), which a form starts a new
list from. A captcha's `site_key` is public (it's in every login page), so it isn't a secret.

### Features

The Features page lists what is on for the realm, by group (sign-in, security, protocols,
integrations, operations): local accounts, sign-up, passkeys, email codes and links,
second factors, captcha, lockout, password checks, terms, PAR, DPoP nonces, dynamic
registration, client ID metadata documents, device flow, CIBA, token exchange,
organizations, SAML, LDAP, SCIM, webhooks, runtime configuration, Redis, metrics and
telemetry, ... Each says whether it is on, whether a change waits for a restart, and what it needs that
the realm doesn't have yet (email for email codes, `telemetry.otlp.endpoint` for tracing,
...; each links to the setting that provides it). A search and **On** / **Off** narrow the
list, and the icon at the end of each row opens its setting.

A feature that one field switches has a switch, for admins when the server has a config
file: it sets that field (`passkeys.enabled`, `local.signup`, `dcr.enabled`, ...) in the
setting's YAML, in the realm's entry or at the top level as the settings page would by
default, and asks first, with the server's check of the change and its diff, as the settings
panel does. A change
the server wouldn't load (turning on email codes without email) shows why, and isn't
saved. The others (identity providers, captcha, webhooks, who reaches the console, ...)
link to their setting. The `GET /admin/api/v1/features` answer:

```json
{
  "realm": "default",
  "features": [
    {"id": "passkeys", "group": "sign_in", "on": true, "key": "passkeys", "path": "passkeys.enabled",
     "toggle": {"key": "passkeys", "path": "passkeys.enabled", "on": "true", "off": "false"}},
    {"id": "signup", "group": "sign_in", "on": false, "key": "local", "path": "local.signup", "value": "invite",
     "toggle": {"key": "local", "path": "local.signup", "on": "open", "off": "invite", "options": ["invite", "domains", "open"]},
     "requires": [{"id": "local", "key": "local", "met": true}]},
    {"id": "email_code", "group": "sign_in", "on": false, "key": "local", "path": "local.email_code.enabled",
     "toggle": {"key": "local", "path": "local.email_code.enabled", "on": "true", "off": "false"},
     "requires": [{"id": "email", "key": "smtp", "met": false}, {"id": "local", "key": "local", "met": true}]},
    {"id": "webhooks", "group": "integrations", "on": false, "key": "webhooks", "path": "webhooks"}
  ]
}
```

`toggle.on` and `toggle.off` are YAML values for the field at `toggle.path`; `options`, for
a small enum, are the values it may take. A feature without `toggle` is changed on its
setting. `requires` are what the server checks when the file loads (`email`, `local`,
`email_sign_in`, `signup`, `sms`, `otlp`, `cimd_hosts`, `terms`, `console`), with the setting that provides each.

## Impersonation

Support staff can sign in as a user to see what they see. It is off unless configured:

```yaml
admin:
  console:
    operators: {groups: [support]}
    impersonation:
      access: {groups: [support-leads]}   # who may (console users only)
      # ttl: 15m                           # how long it lasts: 1m to 1h
      # notify_user: true                  # email the user when it starts
      # allow_admins: false                # console users can't be impersonated
```

From a user's page, an operator or admin allowed by `impersonation.access` gives a reason
(10 to 500 characters, kept in the audit log) and is signed in as the user for `ttl`, in
the same browser. Their own console session is kept aside and comes back when they end the
session from the banner every page shows while it lasts, or when it runs out.

While impersonating:

- Tokens issued to apps carry `"act": {"sub": "<admin's user ID>"}` (RFC 8693) in the
  access and ID tokens, expire when the impersonation does, and come without a refresh
  token. Each is audited (`impersonation_token_issued`).
- The account's security settings are out of reach: password, second factors, passkeys,
  linked sign-ins, email address and deleting the account. So are
  approving consent, devices and sign-in requests (CIBA), and the console itself (`403
  impersonating`).
- Disabled users can't be impersonated, nor (without `allow_admins`) users who have
  console access themselves.

Starting (`impersonation_started`, with the reason and the admin), ending
(`impersonation_ended`) and every token are audited and sent to webhooks
(`impersonation.started`, `impersonation.ended`, `impersonation.token_issued`). With
`notify_user` (the default) and [email](configuration.md#email), the user is emailed when
someone from support signs in as them. In the console, the user's sessions show the support
session and who started it.
