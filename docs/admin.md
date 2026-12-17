# Administration

[← Back to the README](../README.md)

## CLI

The CLI uses the database directly, so run it next to the server (or, with PostgreSQL, anywhere that can reach the database). Use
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

With [realms](configuration.md#realms), `users`, `groups`, `orgs`, `grants`, `audit` and `webhooks` act on one realm. Pass
`--realm ID`; it may be left out only when the config has one realm. `check-config` lists
every realm.

```
gatehouse users list --realm acme
gatehouse users invite ops@acme.example --realm acme
```

## Admin API

Every call needs `Authorization: Bearer <admin token>`, where the token is the one whose
hash is `admin.token_hash`. The paths are under the issuer. With realms, each realm has its
own admin API under its own issuer, which sees only that realm's users, grants and audit
log. It takes the realm's `admin` token or the top-level one.

| Method and path | |
|---|---|
| `GET /admin/api/v1/users?q=` | List or search users. |
| `POST /admin/api/v1/users` | `{"email", "name"}`: invite. Returns `user`, `link`, `emailed` (the invitation is queued to be emailed). |
| `DELETE /admin/api/v1/users/{id}` | Delete a user. |
| `POST /admin/api/v1/users/{id}/reset-link` | Returns `{"link"}`. |
| `POST /admin/api/v1/users/{id}/reset-mfa` | Remove second factors and passkeys. |
| `POST /admin/api/v1/users/{id}/disable` | Disable a user. Their refreshes then fail. |
| `POST /admin/api/v1/users/{id}/enable` | Enable a user. |
| `POST /admin/api/v1/users/{id}/unlock` | End the account's [lockout](configuration.md#account-lockout) and clear its guess counters (the per-network pauses too). `204`, or `404` for an unknown user. |
| `PUT /admin/api/v1/users/{id}/required-actions` | `{"actions": [...]}`: what the user must do at their next sign-in, replacing the list (`[]` clears it): `verify_email`, `update_password`, `configure_totp`, `configure_mfa`, `update_profile`, `accept_terms` (asks for the current terms again). `204`; `400 invalid_action`. See [Required actions](accounts.md#required-actions). |
| `GET /admin/api/v1/grants?user_id=&client_id=&all=true` | List grants. |
| `POST /admin/api/v1/grants/{id}/revoke` | Revoke a grant. |
| `GET /admin/api/v1/audit?event=&limit=` | Audit events: newest first, up to 1000, default 100. |
| `GET /admin/api/v1/clients` | Configured clients. |
| `GET /admin/api/v1/webhooks` | The realm's [webhooks](observability.md#webhooks) (`id`, `url`, `events`, `include_pii`; never the secret), with how many deliveries are `pending` and how many of the last week's `failed`. |
| `GET /admin/api/v1/webhooks/{id}/deliveries?status=&limit=&payload=true` | The delivery log, newest first (up to 1000, default 100): `id`, `msg_id`, `event_type`, `status` (`pending`, `delivered`, `failed`), `attempts`, `last_status`, `last_error`, `next_at`, `delivered_at`, and with `payload=true` the body sent. |
| `POST /admin/api/v1/webhooks/{id}/deliveries/{delivery}/redeliver` | Send a delivery again now, with the same `webhook-id`, retried for the webhook's `retry_for`. `204`. |
| `POST /admin/api/v1/webhooks/{id}/test` | Queue a `webhook.test` message. `202 {"msg_id"}`. |

Errors are JSON `{"error", "error_description"}`: `400` for a bad value (`invalid_name`,
`unknown_role`, `invalid_attribute`, ...), `404 not_found`, and `409` for `conflict` (the
name or slug is taken), `cycle`, `too_deep`, `has_children`, `configured_group`,
`domain_taken` and `last_owner`. Every change is audited.

### Groups, roles and attributes

See [groups](configuration.md#groups), [roles](configuration.md#roles-and-access-rules) and
[attributes](configuration.md#custom-user-attributes).

| Method and path | |
|---|---|
| `GET /admin/api/v1/groups` | Every group, configured (`"source": "config"`) and in the database (`"database"`), with its `path`. |
| `POST /admin/api/v1/groups` | `{"name", "description", "parent"}`: create a database group. `201`. |
| `GET /admin/api/v1/groups/{name}` | A group, with its `members` for a database group. |
| `PATCH /admin/api/v1/groups/{name}` | `{"description", "parent"}` (either; `"parent": ""` makes it top-level). |
| `DELETE /admin/api/v1/groups/{name}` | Delete a group without subgroups; its memberships go with it. |
| `POST /admin/api/v1/groups/{name}/members` | `{"user_id"}`: add a member. `204`. |
| `DELETE /admin/api/v1/groups/{name}/members/{user}` | Remove a member. |
| `GET /admin/api/v1/users/{id}/access` | The user's `groups` (inherited ones too), `paths`, realm `roles`, `assigned` roles, each client's and resource's roles (`clients`), and `organizations`. |
| `POST /admin/api/v1/users/{id}/roles` | `{"role", "client_id"}` or `{"role", "resource"}` or `{"role"}` (a realm role): assign a role. The role must be configured. |
| `DELETE /admin/api/v1/users/{id}/roles/{role}?client_id=&resource=` | Remove an assignment. |
| `GET /admin/api/v1/users/{id}/attributes` | `{"attributes": {"name": value, ...}}`. |
| `PATCH /admin/api/v1/users/{id}/attributes` | `{"attributes": {...}}`: set the values given; `null` removes one. Returns the attributes. |

### Organizations

See [Organizations](organizations.md). `{org}` is an organization's ID or slug.

| Method and path | |
|---|---|
| `GET /admin/api/v1/organizations` | List organizations. |
| `POST /admin/api/v1/organizations` | `{"name", "slug", "domains", "upstream"}`. `201` with the organization. |
| `GET /admin/api/v1/organizations/{org}` | The organization, its `members` and pending `invitations`. |
| `PATCH /admin/api/v1/organizations/{org}` | `{"name", "domains", "upstream"}` (any of them). |
| `DELETE /admin/api/v1/organizations/{org}` | Delete it, with its memberships and invitations. Grants for it stop refreshing. |
| `PUT /admin/api/v1/organizations/{org}/members/{user}` | `{"role", "roles"}`: add a member or change their roles. |
| `DELETE /admin/api/v1/organizations/{org}/members/{user}` | Remove a member. |
| `POST /admin/api/v1/organizations/{org}/invitations` | `{"email", "role", "roles"}`: invite. `201` with `invitation`, `link` and `emailed`. |
| `DELETE /admin/api/v1/organizations/{org}/invitations/{id}` | Revoke an invitation. |
