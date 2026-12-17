# OpenID Connect web apps

[← Back to the README](../README.md)

A server-side web app uses Gatehouse as a normal OpenID Connect provider.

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
   roles in the ID token.
3. The ID token's `aud` is the `client_id`, and `sub` is the Gatehouse user ID. The ID token
   carries `email` and `email_verified` with the `email` scope, `name` and `picture` with
   `profile`, and `roles` with `roles`. It also carries `amr`, `auth_time`, `sid` and
   `at_hash`.
4. **Userinfo**: `GET <issuer>/userinfo` with `Authorization: Bearer <access token>`. The
   token needs the `openid` scope.
5. **Logout** (RP-initiated): send the browser to `<issuer>/logout` with `id_token_hint`,
   `post_logout_redirect_uri` (which must be listed in `post_logout_redirect_uris`) and
   optionally `state`. With a valid hint for the current session, Gatehouse signs out at once
   and redirects. Otherwise the user confirms on a logout page.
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
