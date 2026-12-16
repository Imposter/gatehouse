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
