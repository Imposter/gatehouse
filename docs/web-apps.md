# OpenID Connect web apps

[← Back to the README](../README.md)

A server-side web app uses Gatehouse as a normal OpenID Connect provider.
For a website that doesn't support OpenID Connect, see [Protecting sites](protect-sites.md).

1. Create a secret with `gatehouse secret`. Give the secret to the app and put the hash in
   the config:

   ```yaml
   clients:
     - client_id: notes
       name: Notes
       secret_hash: sha256:...
       redirect_uris: [https://notes.example.com/auth/callback]
       post_logout_redirect_uris: [https://notes.example.com/]
       access: {any_user: true}
       first_party: true
   ```

2. Point the app's OIDC library at the issuer. It reads
   `<issuer>/.well-known/openid-configuration` and uses the authorization code flow with
   PKCE (S256, required) and the scopes `openid email profile`, plus `roles` if it wants
   roles in the ID token. An app whose OIDC sign-in can't send PKCE (Gitea, Portainer)
   needs `pkce: optional` on its client: see [PKCE](configuration.md#pkce).
3. The ID token's `aud` is the `client_id`, and `sub` is the Gatehouse user ID. The ID token
   carries `email` and `email_verified` with the `email` scope, `name` and `picture` with
   `profile`, and `roles` (and the client's own roles in `resource_access`) with `roles`.
   With the client's settings it can also carry `groups` (the `groups` scope),
   [mapped claims](configuration.md#claim-mappers) and the
   [organization](organizations.md) (`org_id`, `org_slug`, `org_name`, `org_roles`). It
   also carries `amr`, `auth_time`, `sid` and `at_hash`.
4. **Userinfo**: `GET <issuer>/userinfo` with `Authorization: Bearer <access token>`. The
   token needs the `openid` scope.
5. **Logout** (RP-initiated): send the browser to `<issuer>/logout` with `id_token_hint`,
   `post_logout_redirect_uri` (which must be listed in `post_logout_redirect_uris`) and
   optionally `state`. With a valid hint for the current session, Gatehouse signs out at once
   and redirects. Otherwise the user confirms on a logout page. With a
   `backchannel_logout_uri`, the client is also told server to server, by a logout token
   naming the session's `sid`, whenever the session ends, wherever that happens
   ([back-channel logout](configuration.md#back-channel-logout)).
6. **Revocation** (RFC 7009): `POST <issuer>/revoke` with the client's credentials. Revoking
   a refresh or access token revokes its whole grant.
7. **Introspection** (RFC 7662): `POST <issuer>/introspect` with the client's credentials and
   `token`. A confidential client sees its own access and refresh tokens; anything else is
   `{"active": false}`.

## Client authentication without a shared secret

Instead of a secret, a client can sign a short JWT with its own key (`private_key_jwt`), or
present a TLS client certificate (`tls_client_auth`, `self_signed_tls_client_auth`):

```yaml
clients:
  - client_id: notes
    jwks_uri: https://notes.example.com/.well-known/jwks.json   # or jwks: {keys: [...]}
    redirect_uris: [https://notes.example.com/auth/callback]
    access: {any_user: true}
```

Most OIDC libraries support `private_key_jwt`. Set the assertion's `aud` to the issuer. See
[Client authentication](configuration.md#client-authentication) for the rules, and
[mTLS](configuration.md#mtls-client-certificates) for certificates behind a TLS proxy.

## Services (client credentials)

A backend job or service that calls an API as itself gets a token with the client
credentials grant ([configuration](configuration.md#service-clients-client-credentials)):

```sh
curl -u billing-worker:$SECRET -d grant_type=client_credentials \
     -d resource=https://api.example.com/billing -d scope=billing:read \
     https://auth.example.com/token
```

The token has no user: its `sub` is the `client_id`. There is no refresh token; ask for a
new access token when it expires.

## Calling another API for the user (token exchange)

A service that received a user's access token can exchange it for a token for another API
it calls on the user's behalf ([configuration](configuration.md#token-exchange)), proving
who it is with its own client credentials token as the actor:

```sh
curl -u orders-api:$SECRET \
     -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
     -d subject_token=$USER_ACCESS_TOKEN \
     -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
     -d actor_token=$OWN_CLIENT_CREDENTIALS_TOKEN \
     -d actor_token_type=urn:ietf:params:oauth:token-type:access_token \
     -d resource=https://api.example.com/billing \
     https://auth.example.com/token
```

The new token is the user's (`sub`), for the other API (`aud`), with `act: {"sub": "orders-api"}`.

## Devices and command-line tools (device authorization)

A TV app or a CLI that can't open a browser itself uses the device authorization grant
([configuration](configuration.md#devices-device-authorization)):

```sh
curl -d client_id=tv-app -d scope="openid offline_access" https://auth.example.com/device_authorization
# {"device_code":"...","user_code":"BCDF-GHJK","verification_uri":"https://auth.example.com/device",
#  "verification_uri_complete":"https://auth.example.com/device?user_code=BCDF-GHJK","expires_in":600,"interval":5}
```

Show the user code and the URI (or a QR code of `verification_uri_complete`), then poll every
`interval` seconds:

```sh
curl -d client_id=tv-app -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
     -d device_code=$DEVICE_CODE https://auth.example.com/token
```

until the answer is no longer `authorization_pending` (on `slow_down`, wait 5 seconds
longer from then on).

## Pushed and signed authorization requests, signed responses, DPoP

All optional, and supported by most current OAuth libraries (they are part of FAPI 2.0):

- **PAR** (RFC 9126): push the authorization request to `<issuer>/par` with the client's
  credentials, then send the browser to `/authorize?client_id=notes&request_uri=<urn>`.
  Nothing about the request is in the browser's URL, and a bad request fails at once.
  `require_pushed_authorization_requests: true` on the client (or `par.required`) makes it
  the only way.
- **Request objects** (RFC 9101): sign the request's parameters as a JWT with the client's key
  (`iss` the client, `aud` the issuer) and send it as `request`, at `/authorize` or `/par`.
  `require_signed_request_object: true` makes it the only way.
- **JARM**: add `response_mode=jwt`, and the code comes back inside a JWT signed by Gatehouse
  (`response`), which the client verifies with the issuer's JWKS before using the code.
- **DPoP** (RFC 9449): send a `DPoP` proof with every token request, and use the access token
  as `Authorization: DPoP <token>` with a new proof. A stolen token or refresh token (of a
  public client) is then useless without the client's key. `dpop_bound_access_tokens: true`
  makes it required.

```sh
curl -u notes:$SECRET -d response_type=code -d redirect_uri=https://notes.example.com/auth/callback \
     -d scope=openid -d code_challenge=$CHALLENGE -d code_challenge_method=S256 https://auth.example.com/par
# {"request_uri":"urn:ietf:params:oauth:request_uri:...","expires_in":60}
```

See [authorization request hardening](configuration.md#authorization-request-hardening),
[PAR](configuration.md#par-pushed-authorization-requests) and
[DPoP](configuration.md#dpop-proof-of-possession).
