# Observability: webhooks, metrics, traces, health

[← Back to the README](../README.md)

- [Webhooks](#webhooks): the realm's events (sign-ups, sign-ins, revocations, changes),
  signed and pushed to your endpoints.
- [Metrics](#metrics): OpenTelemetry metrics, scraped by Prometheus on a listener of their
  own, pushed over OTLP, or both.
- [Tracing](#tracing): OpenTelemetry traces over OTLP, sampled; off by default.
- [Refused sign-ins](#refused-sign-ins): why a sign-in request ended on the error page,
  logged and audited.
- [What is never recorded](#what-is-never-recorded) in a metric or a span.
- [Health and readiness](#health-and-readiness): `/healthz` and `/readyz`.

## Webhooks

Every action Gatehouse audits can be sent on to a webhook: one place (the audit log) feeds
both, so a webhook sees exactly what `gatehouse audit` shows, whether it was done in a
browser, through the admin API or with the CLI. Webhooks are per realm, and off unless
configured.

```yaml
webhooks:
  - id: crm                                # names it in the admin API, the CLI and the delivery log
    url: https://hooks.example.com/gatehouse
    secret_file: secrets/webhook-crm       # whsec_..., from `gatehouse webhooks secret` (or secret:)
    events: [user.created, user.deleted, login.failed, grant.revoked]   # or ["*"]
    # include_pii: false                   # true adds the user's email, name and the client's IP
    # timeout: 10s                         # each attempt; at most 30s
    # retry_for: 24h                       # how long a failing delivery is retried (1m to 168h)
    # previous_secret_file: secrets/webhook-crm.old   # while rotating: both signatures are sent
```

- **The URL is the operator's.** Events go only to the URLs in the config, over https (http
  only to localhost). Redirects are not followed (a `3xx` counts as a failure), each attempt
  has the webhook's timeout, and at most 4 KiB of an answer is read (and ignored).
- **Delivered at least once, in no particular order.** An event is queued in the database in
  the same transaction as its audit row, and a worker on any instance delivers it. A `2xx`
  answer delivers it. Anything else (an error, a timeout, a `4xx` or `5xx`) is retried after
  5s, doubling to at most an hour between attempts (with some jitter), until `retry_for` has
  passed; then it is given up and shows as `failed` in the delivery log. A worker that dies
  mid-delivery loses its lease after a minute and another instance sends the message again,
  so a message can arrive twice: deduplicate by `webhook-id`, which is the same on every
  attempt and redelivery. Retries and several workers mean messages can arrive out of
  order: use `timestamp` (when the event happened) to order them.
- **The delivery log** keeps a week of deliveries (pending, delivered, failed), with their
  attempts and the last answer: `gatehouse webhooks deliveries ID` or the admin API. Any
  delivery can be redelivered, and `gatehouse webhooks test ID` sends a `webhook.test`
  message.

### Messages

Messages follow [Standard Webhooks](https://www.standardwebhooks.com): a JSON `POST` with
these headers.

| Header | |
|---|---|
| `webhook-id` | The message's ID (`msg_...`): the same on every attempt. |
| `webhook-timestamp` | When this attempt was signed, in Unix seconds. |
| `webhook-signature` | `v1,<base64 HMAC-SHA256>`; two of them, space-separated, while a `previous_secret` is set. |
| `content-type` | `application/json` |
| `user-agent` | `Gatehouse-Webhooks/1` |

```json
{
  "type": "user.created",
  "timestamp": "2026-12-17T09:30:12Z",
  "data": {
    "id": "evt_3cW0b...",
    "realm": "default",
    "audit_event": "signup",
    "user_id": "q1Zt2...",
    "client_id": "web",
    "ip": "203.0.113.7",
    "user": {"email": "ada@example.com", "email_verified": false, "name": "Ada", "upstream": "local", "disabled": false}
  }
}
```

`data.id` is the event's ID, the same for every webhook it goes to. `user_id`, `client_id`,
`grant_id` and `resource` are there when the event has them; `detail` is the audit event's
own particulars, as the audit log has them. `ip` and `user` (the user's current email, name
and state, when the user still exists) are sent only to webhooks with `include_pii: true`.
Without it an event names a user only by their Gatehouse ID (their `sub`).

### Event types

| Type | Audit events |
|---|---|
| `user.created` | `signup`, `user_invited`, `user_created` (first sign-in with a provider) |
| `user.updated` | `profile_updated`, `user_updated` (an admin's edit), `attributes_changed` |
| `user.deleted` | `account_deleted` (by the user, an admin or the CLI) |
| `user.disabled`, `user.enabled` | `user_disabled`, `user_enabled` |
| `user.locked`, `user.unlocked` | `account_locked`, `account_locked_out`, `second_factor_locked`; `account_unlocked` |
| `user.required_actions_set`, `user.terms_accepted` | `required_actions_set`, `terms_accepted` |
| `login.succeeded`, `login.failed`, `login.denied` | `login`, `login_failed`, `login_denied` (any method: password, passkey, emailed code or link, provider) |
| `login.stepped_up` | `step_up` (a session sent to sign in again for a stronger ACR level) |
| `session.ended` | `logout`, `session_revoked`, `sessions_revoked` (an admin ended all of a user's) |
| `grant.created`, `grant.revoked`, `consent.denied` | `grant_created`, `grant_revoked`, `grants_revoked` (an admin revoked all of a user's), `consent_denied` |
| `token.revoked` | `token_revoked` |
| `token.reuse_detected` | `refresh_reuse_detected`, `code_reuse_detected`, `device_code_reuse_detected`, `ciba_reuse_detected` |
| `password.changed`, `password.removed`, `password.reset_requested` | `password_changed`, `password_set`; `password_removed`; `password_reset_requested` |
| `mfa.enrolled`, `mfa.removed` | `mfa_added`; `mfa_removed`, `mfa_reset` |
| `mfa.recovery_codes_created`, `mfa.recovery_code_used` | `recovery_codes_created`, `recovery_code_used` |
| `passkey.added`, `passkey.removed` | `passkey_added`, `passkey_removed` |
| `identity.linked`, `identity.unlinked` | `identity_linked`, `identity_unlinked` |
| `email.verified`, `email.changed` | `email_verified`, `email_changed` |
| `phone.verified`, `phone.removed` | `phone_verified`, `phone_removed` |
| `role.assigned`, `role.unassigned` | `role_assigned`, `role_unassigned` |
| `group.created`, `group.updated`, `group.deleted`, `group.member_added`, `group.member_removed` | the `group_*` events |
| `org.created`, `org.updated`, `org.deleted`, `org.member_removed` | the `org_*` events |
| `org.member_added` | `org_member_set` (also when a member's roles change) |
| `org.invitation_created`, `org.invitation_accepted`, `org.invitation_declined`, `org.invitation_revoked` | `org_invited`, `org_invitation_*` |
| `client.registered` | `client_registered` (dynamic client registration) |
| `client.created`, `client.updated`, `client.deleted`, `client.secret_rotated` | the `client_*` events of [runtime clients](admin.md#clients-resources-and-roles) |
| `resource.created`, `resource.updated`, `resource.deleted`, `resource.secret_rotated` | the `resource_*` events |
| `role.created`, `role.updated`, `role.deleted` | `role_created`, `role_updated`, `role_deleted` (runtime roles) |
| `config.settings_changed` | `settings_changed`: a setting changed in the config file from the [admin console](admin.md#settings) |
| `impersonation.started`, `impersonation.ended`, `impersonation.token_issued` | the `impersonation_*` events ([impersonation](admin.md#impersonation)) |
| `device.approved`, `device.denied` | `device_approved`, `device_denied` |
| `ciba.approved`, `ciba.denied` | `ciba_approved`, `ciba_denied` |
| `directory.synced`, `directory.sync_failed` | `directory_synced`, `directory_sync_failed` (an [LDAP sync](directory.md#sync)) |
| `security.many_failed_logins`, `security.captcha_failed`, `security.scim_auth_failed` | `many_failed_logins`, `captcha_failed`, `scim_auth_failed` (a wrong [SCIM](directory.md#scim-20-provisioning) token) |
| `security.saml_rejected` | `saml_request_rejected` (an AuthnRequest or LogoutRequest refused), `saml_response_rejected` (a SAML upstream's Response refused) |
| `webhook.test` | sent by `gatehouse webhooks test` and the admin API only |

Not sent: token issuance and refusals (`code_issued`, `token_refreshed`, `refresh_denied`,
...: high volume, and [metrics](#metrics) count them), Gatehouse's own deliveries (mail,
text messages, `email_code_sent`, back-channel notifications, provider tokens revoked), and requests whose outcome
is an event of its own (`ciba_requested`, `email_change_requested`, `login_continued_in_browser`, `app_attested`), and
[refused sign-in requests](#refused-sign-ins) (`sign_in_refused`, `app_attestation_failed`: anyone can make those up).

### Verifying a message

Check the signature over the raw body (before parsing it), with a constant-time compare,
and refuse timestamps more than five minutes from your clock. The key is the base64 after
`whsec_`. Any [Standard Webhooks library](https://github.com/standard-webhooks/standard-webhooks)
does all of this; by hand:

```go
func verify(secret string, r *http.Request, body []byte) bool {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return false
	}
	id, ts := r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp")
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || math.Abs(float64(time.Now().Unix()-t)) > 300 {
		return false
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + ts + "."))
	m.Write(body)
	want := m.Sum(nil)
	for _, sig := range strings.Fields(r.Header.Get("webhook-signature")) {
		if v, b64, ok := strings.Cut(sig, ","); ok && v == "v1" {
			if got, err := base64.StdEncoding.DecodeString(b64); err == nil && hmac.Equal(got, want) {
				return true
			}
		}
	}
	return false
}
```

```python
import base64, hashlib, hmac, time

def verify(secret: str, headers, body: bytes) -> bool:
    key = base64.b64decode(secret.removeprefix("whsec_"))
    msg_id, ts = headers["webhook-id"], headers["webhook-timestamp"]
    if abs(time.time() - int(ts)) > 300:
        return False
    signed = msg_id.encode() + b"." + ts.encode() + b"." + body
    want = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    return any(
        hmac.compare_digest(sig.split(",", 1)[1], want)
        for sig in headers["webhook-signature"].split()
        if sig.startswith("v1,")
    )
```

Then answer `2xx` quickly (queue the work), and drop a `webhook-id` you have already
handled.

**Rotating a secret:** add the new one as `secret` and the old one as `previous_secret`, so
every message carries both signatures; move the receiver to the new secret; then remove
`previous_secret`.

## Metrics

Gatehouse records its metrics with [OpenTelemetry](https://opentelemetry.io), and sends them
where you configure, both if you like. Off by default.

- **Prometheus.** With `metrics.listen`, Gatehouse serves `/metrics` in the Prometheus text
  format (and [`/healthz` and `/readyz`](#health-and-readiness)) on a listener of its own,
  which isn't the public port: keep it on a private address and let only Prometheus reach it.
- **OTLP push.** With `telemetry.otlp.endpoint`, Gatehouse pushes the same metrics to an
  OpenTelemetry collector (or any OTLP receiver) every `telemetry.metrics.export_interval`.

Both are settings of the whole server (top level, with realms).

```yaml
metrics:
  listen: 127.0.0.1:9090                   # Prometheus scrapes http://127.0.0.1:9090/metrics

telemetry:
  service_name: gatehouse                  # service.name (default)
  resource_attributes:                     # added to every metric and span
    deployment.environment.name: production
  otlp:
    endpoint: https://otel.example.com:4318   # /v1/metrics and /v1/traces are added
    # protocol: http/protobuf              # or grpc (endpoint is then host:port)
    headers_file: secrets/otlp-headers     # "Authorization: Bearer ..." lines (or headers:)
    # insecure: false                      # true (plain http) only to a collector on localhost
    # timeout: 10s                         # each export; 1s to 1m
  metrics:
    # enabled: true                        # push metrics with an endpoint; false: traces only
    # export_interval: 60s                 # at least 5s
  traces:
    enabled: false                         # see Tracing
    # sample_ratio: 0.1
    # db_statements: false
```

Names below are as Prometheus shows them; over OTLP they are the OpenTelemetry names
(`http.server.request.duration`, `gatehouse.sign_ins`, ...), without the `_total` and unit
suffixes, with the same attributes (dots for underscores).

| Metric | Labels | |
|---|---|---|
| `http_server_request_duration_seconds` | `http_route`, `http_request_method`, `http_response_status_code` | The [semantic conventions'](https://opentelemetry.io/docs/specs/semconv/http/http-metrics/) request duration histogram (its `_count` counts requests). `http_route` is the pattern matched (`/api/v1/interactions/{id}`, with the realm's issuer path), never the path itself, and absent when nothing matched; unusual methods are `_OTHER`. |
| `gatehouse_token_requests_total` | `realm`, `grant_type`, `client`, `result` | Token requests from authenticated clients: `issued` or `error`. |
| `gatehouse_sign_ins_total` | `realm`, `method`, `result` | `method` is `local`, `passkey`, `email` (a code or link), a configured provider's ID, or `second_factor` for a failed second step; `result` is `success`, `failure` or `denied`. |
| `gatehouse_mfa_verifications_total` | `realm`, `method`, `result` | Second factors at sign-in (`totp`, `sms`, `email`, `passkey`, `recovery`). |
| `gatehouse_mfa_enrollments_total` | `realm`, `method` | TOTP, SMS and passkeys added. |
| `gatehouse_step_ups_total` | `realm` | Sessions sent to sign in again for a stronger ACR level. |
| `gatehouse_terms_accepted_total` | `realm` | Terms of service accepted. |
| `gatehouse_rate_limited_total` | `realm`, `limit` | Requests a rate limit refused (`authorize`, `token`, `api`, `login`, `register`, `scim`). |
| `gatehouse_saml_messages_total` | `realm`, `role` (`idp`, `sp`), `result` (`issued`, `rejected`) | SAML assertions issued, and SAML messages refused ([SAML](saml.md)). |
| `gatehouse_captcha_verifications_total` | `realm`, `flow`, `result` | `passed`, `failed`, `missing`, `unavailable`. |
| `gatehouse_directory_operations_total` | `realm`, `directory`, `operation`, `result` | LDAP `search` (`found`, `not_found`, `error`), `bind` (`success`, `failure`, `error`) and `sync` (`success`, `error`). |
| `gatehouse_directory_changes_total` | `realm`, `directory`, `change` | What directories changed: `group_added`, `group_removed`, `disabled`, `enabled`. |
| `gatehouse_scim_requests_total` | `realm`, `client`, `resource`, `method`, `status` | SCIM requests; `resource` is `Users`, `Groups` or `other`, `client` `none` without a valid token. |
| `gatehouse_outbox_deliveries_total` | `realm`, `queue`, `result` | Mail, back-channel notifications and webhooks: `delivered`, `retry`, `failed`. |
| `gatehouse_outbox_pending` | `realm`, `queue` | Messages waiting, read at each collection. |
| `gatehouse_outbox_oldest_age_seconds` | `realm`, `queue` | The oldest waiting message's age: alert on it. |
| `gatehouse_database_up` | | 1 if the database answered at this collection and its schema is current. |
| `gatehouse_redis_up` | | 1 if Redis answered (only with `redis`). |
| `gatehouse_instances_live` | | Instances sharing the database seen in the last two minutes (from their heartbeats; every instance reports the same count). |
| `gatehouse_instances_config_hashes` | | Distinct config files the live instances run: alert when it stays above 1 (instances run different configurations; see the console's dashboard). |
| `db_client_connection_count` | `db_client_connection_state` (`idle`, `used`) | The database connection pool, as the semantic conventions name it; also `db_client_connection_max`, `db_client_connection_wait_count_total` and `db_client_connection_wait_time_seconds_total`. |
| `gatehouse_build_info` | `version` | Build information. |
| `go_*` | | The Go runtime (`go_memory_used_bytes`, `go_goroutine_count`, ...), from OpenTelemetry's runtime instrumentation. |
| `target_info` | `service_name`, `service_version`, ... | The resource. |

**Labels stay few.** They never hold a user ID, an email, an address or a value from a
request: routes are patterns, a `client` label is a configured client's ID, and every
metadata-document or registered client (whose IDs anyone can mint) counts as `dynamic`.
Sign-in methods outside the known set are `other`.

## Tracing

Off by default; with it off, nothing is instrumented and tracing costs nothing. With
`telemetry.traces.enabled` (and `telemetry.otlp.endpoint`), Gatehouse exports spans over
OTLP:

- **A server span for every request**, named by the method and route pattern
  (`GET /authorize`, `POST /realms/acme/token`), never the path.
- **A client span for every outbound request**: to upstream providers (discovery, code
  exchange, user info), webhooks, back-channel logout and CIBA pings, client metadata
  documents and `jwks_uri` keys, the captcha provider, the breached-password check and the
  text message provider. Each is named by its method and has `gatehouse.peer` (`upstream`,
  `webhook`, `backchannel`, `client_metadata`, `jwks`, `captcha`, `breach_check`, `sms`).
- **A span for every database statement**, named by its operation and table
  (`SELECT users`), and one for every Redis command (with `redis`).

**Propagation.** A request's W3C `traceparent` (and `tracestate`) is continued, and sent on
in every outbound request the request makes, so a trace runs from your proxy or client
through Gatehouse to the upstream provider. Background work (mail, webhook and back-channel
deliveries) starts traces of its own.

**Sampling.** `sample_ratio` (default `0.1`, 0 to 1) is the share of traces kept, decided
from the trace ID. A child of one of Gatehouse's own sampled spans is always kept. A
request with a `traceparent` from outside is continued in its trace, but sampled by
`sample_ratio` whatever its sampled flag says: anyone on the internet can send that header,
and it must not make every request recorded.

**Statements.** `db_statements: true` adds each statement's SQL to its span (with
placeholders, never the values). It is off by default: Gatehouse never logs its queries,
and a statement's shape is seldom worth it.

**Headers.** `telemetry.otlp.headers` (or `headers_file`, one `Name: value` per line, kept
out of the config) are sent with every export, usually a collector's token.
`insecure: true` exports without TLS, and only to a collector on localhost (a sidecar).

## Refused sign-ins

When a sign-in request ends on Gatehouse's error page instead of going back to the app, the
page only says what kind of problem it was ("This app is not allowed to use this sign-in",
"This link has expired"). The real reason goes to the log and the audit log:

```
level=INFO msg="sign-in refused" error=invalid_client client_id=https://app.example.com/oauth/client reason="client metadata document refused: client_id host \"app.example.com\" is not allowlisted" path=/authorize user="" ip=203.0.113.7
```

and a `sign_in_refused` audit event with the `client_id`, the user if someone is signed in,
the source address, and in its detail `error` (the page's code), `reason` and `path`. Find
them in the console's audit log (Sign-in > Sign-in request refused), with
`gatehouse audit --event sign_in_refused`, or with `GET /admin/api/v1/audit?event=sign_in_refused`.

They cover `/authorize` (an unknown client, a metadata document refused and why, a
registered client that is gone, a redirect URI that isn't registered, a malformed, pushed or
signed request refused), resuming after sign-in, and signing in with an upstream provider
(an expired or foreign sign-in, the provider unavailable, cancelled or its answer refused).
Some reasons, as they read:

| `reason` | What to do |
| --- | --- |
| `client metadata document refused: client_id host "…" is not allowlisted` | Add the app's host to [`cimd.allowed_hosts`](configuration.md). |
| `client metadata document refused: response_types must be ["code"]` | The app's document asks for a flow Gatehouse doesn't support. |
| `not a configured client, and no registered client has this ID …` | The app registered itself (DCR) and the registration is gone: it registers again when it next connects. |
| `redirect_uri is not one the client registered: …` | The app sent a callback it didn't register. Only the URI's scheme, host and path are recorded. |

A redirect URI's query and fragment are never recorded, nor are the request's other
parameters. Since anyone can send `/authorize` a made-up `client_id`, refusals are
recorded at most 10 a minute from one network (a /24, or a /48 for IPv6) and 120 a minute
in all. Past that the browser still gets the error page, and Gatehouse logs one warning a
minute that some refusals weren't recorded.

## What is never recorded

Metrics and spans hold only the method, the route pattern, the scheme, the status, the
realm and Gatehouse's own labels (above), and for outbound requests the peer's host name.
Never:

- the raw path (it carries IDs), the query string (codes, states, login hints), any header
  (cookies, `Authorization`, the user agent), or a request or response body;
- the client's IP address, a user's ID, email, name or phone number, a token or a code;
- an outbound request's path or query (an upstream's URLs or a client's `jwks_uri` can carry
  identifiers);
- a database or Redis statement's values (and the statement itself unless
  `db_statements`), or an error's message: a failed span has `error.type`
  (`db_error`, `connection`, `timeout`, a status code) and no exception event, since a
  database's or a network error's text can quote an email, a hash or an address.

That's also why Gatehouse instruments its HTTP server and client with its own small
middleware rather than the contrib `otelhttp` package (which records the client's address,
the user agent and outbound URLs with their queries), and the database with its own GORM
callbacks rather than `gorm.io/plugin/opentelemetry` (which records error messages, and
links database drivers Gatehouse doesn't use). Redis spans come from `redisotel`, with
statements off.

## Health and readiness

| Path | |
|---|---|
| `/healthz` | `200 {"status":"ok"}` while the process serves. For liveness checks; `gatehouse health` asks it. |
| `/readyz` | `200` when the database answers, its schema is current (every migration this build knows is applied) and Redis, when configured, answers; otherwise `503`, with which check failed: `{"status":"unavailable","checks":{"database":"ok","migrations":"pending","redis":"unreachable"}}`. For readiness checks and load balancers. |

Both are under each realm's issuer (`/realms/acme/readyz`) and at the root with several
realms, and on the metrics listener. They need no token and say nothing beyond the above.
