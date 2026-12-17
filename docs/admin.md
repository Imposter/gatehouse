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
gatehouse users disable ID | enable ID | delete ID
gatehouse grants list [--user ID] [--client ID] [--all]
gatehouse grants revoke ID
gatehouse audit [--event NAME] [--limit N] [--json]
gatehouse version
```

With [realms](configuration.md#realms), `users`, `grants` and `audit` act on one realm. Pass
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
| `GET /admin/api/v1/grants?user_id=&client_id=&all=true` | List grants. |
| `POST /admin/api/v1/grants/{id}/revoke` | Revoke a grant. |
| `GET /admin/api/v1/audit?event=&limit=` | Audit events: newest first, up to 1000, default 100. |
| `GET /admin/api/v1/clients` | Configured clients. |
