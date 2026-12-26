# Configuration reference

<!-- Made by go generate ./internal/config from the Go doc comments of the config types.
     Don't edit it here: change the comment, then run go generate. -->

Every key of `gatehouse.yaml`, by top-level setting, in the order the admin console
lists them. A key left out takes its default. [Configuration](configuration.md) explains how
the pieces fit together; this page is the list.

- `gatehouse config explain PATH` says the same about one field (`gatehouse config explain lockout.duration`).
- `gatehouse config schema` prints a [JSON Schema](config.schema.json) of the file. An editor with the
  YAML language server checks the file and completes keys with this first line:

  ```yaml
  # yaml-language-server: $schema=https://raw.githubusercontent.com/Imposter/gatehouse/main/docs/config.schema.json
  ```

- Paths: `a.b` is key `b` in section `a`; `a[].b` is key `b` of each item of list `a`;
  `a.*.b` is key `b` of each value of mapping `a`.
- Any value can be written as `${NAME}`, read from the environment when the file loads.
- With a `realms` list, a realm's entry takes the same keys as the top level, except the
  server's own (their help says "Server-wide").

## `issuer`: Issuer URL

| Key | Type | Default | What it is |
|---|---|---|---|
| `issuer` | text |  | **Issuer URL**. The public URL every endpoint lives under, and the iss of every token. https (http for localhost only), ASCII only; it may have a path. Required. Example: `https://auth.example.com`. [More](configuration.md#issuer-listen-data). |

## `listen`: Listen address

A change waits for a restart.

| Key | Type | Default | What it is |
|---|---|---|---|
| `listen` | text | `:8080` | **Listen address**. The address and port the server listens on, as `host:port` or `:port`. Server-wide. Example: `127.0.0.1:8080`. [More](configuration.md#issuer-listen-data). |

## `data_dir`: Data folder

A change waits for a restart.

| Key | Type | Default | What it is |
|---|---|---|---|
| `data_dir` | text |  | **Data folder**. Holds the SQLite database, the signing keys and `secret.key`. Empty means `$GATEHOUSE_DATA_DIR`, else `data` beside the config file. Example: `/var/lib/gatehouse`. [More](configuration.md#issuer-listen-data). |

## `database`: Database

A change waits for a restart.

| Key | Type | Default | What it is |
|---|---|---|---|
| `database` | text |  | **Database**. A SQLite file, or a PostgreSQL URL (`postgres://...?sslmode=verify-full`). Empty means `gatehouse.db` in the data folder. Example: `postgres://gatehouse@db.example.com/gatehouse?sslmode=verify-full`. [More](configuration.md#databases). |

## `signing`: Signing

| Key | Type | Default | What it is |
|---|---|---|---|
| `signing` | section |  | **Signing**. The algorithms and keys tokens are signed with. [More](signing.md). |
| `signing.algorithms` | list of text |  | **Signing algorithms**. The JWT signing algorithms to enable, each with its own key, published in discovery and the JWKS: RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA. Empty means all ten. [More](signing.md). |
| `signing.default` | text | `ES256` | **Default algorithm**. The algorithm tokens are signed with unless a client or resource sets signing_alg. It must be one of the enabled algorithms. `ES256`: ES256. ECDSA with P-256 and SHA-256. Small, fast, widely supported. `ES384`: ES384. ECDSA with P-384 and SHA-384. `ES512`: ES512. ECDSA with P-521 and SHA-512. `EdDSA`: EdDSA. Ed25519. Fast, but not every client supports it. `RS256`: RS256. RSA with SHA-256. The one every OIDC client supports. `RS384`: RS384. RSA with SHA-384. `RS512`: RS512. RSA with SHA-512. `PS256`: PS256. RSA-PSS with SHA-256. `PS384`: PS384. RSA-PSS with SHA-384. `PS512`: PS512. RSA-PSS with SHA-512. [More](signing.md#choosing-per-client-or-resource). |
| `signing.keys_dir` | text |  | **Keys directory**. Where the signing keys are kept, one per algorithm, generated on first start. Empty means `keys` in data_dir (`realms/<id>/keys` for a realm other than the default one). Example: `/var/lib/gatehouse/keys`. Advanced. |
| `signing.previous_keys` | list of text |  | **Previous keys**. Retired key files ("path" or "ALG:path") whose public keys stay in the JWKS after a rotation, so tokens they signed keep verifying until they expire. Advanced. [More](signing.md#rotation). |

## `trusted_proxies`: Trusted proxies

| Key | Type | Default | What it is |
|---|---|---|---|
| `trusted_proxies` | list of text |  | **Trusted proxies**. Addresses or CIDR ranges of the proxies whose `X-Forwarded-For` (and client certificate header) Gatehouse trusts. Empty trusts none. [More](configuration.md#issuer-listen-data). |

## `upstreams`: Upstream providers

| Key | Type | Default | What it is |
|---|---|---|---|
| `upstreams` | list of sections |  | **Upstream providers**. External identity providers people sign in with: OpenID Connect, plain OAuth 2.0 (such as GitHub) or SAML. [More](configuration.md#upstreams). |
| `upstreams[].id` | text |  | **Upstream ID**. A short name for the provider, used in its redirect URI (`<issuer>/callback/<id>`) and in `<id>:<sub>` subjects. Lowercase letters, digits, - and _; local, passkey and unlinked are reserved. Example: `google`. [More](configuration.md#upstreams). |
| `upstreams[].name` | text |  | **Display name**. What the sign-in page's button and the account page call the provider. Empty means the preset's name, or else the ID. Example: `Google`. |
| `upstreams[].type` | text | `oidc` | **Provider type**. How Gatehouse talks to the provider: oidc (an OpenID Connect issuer), oauth2 (a plain OAuth 2.0 provider with a user info API), saml (a SAML 2.0 identity provider) or apple (Sign in with Apple). A preset sets it. `oidc`: OpenID Connect. Any OpenID Connect provider: the issuer's discovery document gives the endpoints. `oauth2`: OAuth 2.0. A plain OAuth 2.0 provider with a user info API: you give the endpoints. `saml`: SAML 2.0. A SAML 2.0 identity provider, set up under saml. `apple`: Sign in with Apple. Apple accounts, with the key from your Apple developer account under apple. |
| `upstreams[].preset` | text |  | **Preset**. A well-known provider whose settings to fill in: google, apple, github, gitlab, discord, facebook or x. Anything you set yourself overrides the preset's value. `google`: Google. A Google Cloud OAuth client. `apple`: Apple. Sign in with Apple, with the key from your Apple developer account under apple. `github`: GitHub. A GitHub OAuth app. `gitlab`: GitLab. GitLab.com, through OpenID Connect. `discord`: Discord. A Discord application. `facebook`: Facebook. A Meta app with Facebook Login. `x`: X. An X (Twitter) app with OAuth 2.0. [More](configuration.md#plain-oauth-20-providers-and-presets). |
| `upstreams[].issuer` | text |  | **Issuer URL**. The OpenID Connect issuer, whose discovery document gives the endpoints. Only for type oidc, which needs it. Example: `https://accounts.google.com`. |
| `upstreams[].client_id` | text |  | **Client ID**. The client ID Gatehouse was given when it was registered at the provider. Required, except for type saml. For type apple, the Services ID. |
| `upstreams[].client_secret` | text |  | **Client secret**. The client secret from the provider. Not for types saml and apple, nor with token_endpoint_auth_method none. |
| `upstreams[].client_secret_file` | text |  | **Client secret file**. A file holding the client secret, in place of client_secret. Relative paths are from the config file's directory. Example: `/run/secrets/google-client-secret`. |
| `upstreams[].scopes` | list of text |  | **Scopes**. The scopes to ask the provider for. Empty means openid, email and profile for type oidc, name and email for type apple, or the preset's scopes. |
| `upstreams[].authorization_endpoint` | text |  | **Authorization endpoint**. The provider's authorization URL, where users are sent to sign in. Only for type oauth2, which needs it (or a preset). Example: `https://oauth.example.com/authorize`. Advanced. |
| `upstreams[].token_endpoint` | text |  | **Token endpoint**. The provider's token URL, where Gatehouse exchanges the code for an access token. Only for type oauth2, which needs it (or a preset). Example: `https://oauth.example.com/token`. Advanced. |
| `upstreams[].userinfo_endpoint` | text |  | **User info endpoint**. The provider's API URL that says who signed in, read with the access token. Only for type oauth2, which needs it (or a preset). Example: `https://api.example.com/user`. Advanced. |
| `upstreams[].emails_endpoint` | text |  | **Emails endpoint**. An API URL that lists the user's addresses the way GitHub's /user/emails does. When set, the email is the primary address from it, and only if it is verified. Example: `https://api.example.com/user/emails`. Advanced. |
| `upstreams[].token_endpoint_auth_method` | text | `client_secret_basic` | **Token endpoint authentication**. How Gatehouse authenticates at the token endpoint: client_secret_basic, client_secret_post, or none (a public client: PKCE only, no secret). Only for type oauth2. Advanced. |
| `upstreams[].pkce` | true or false | `true` | **PKCE**. Sends a PKCE (S256) challenge with each sign-in. Turn it off only for an oauth2 provider that refuses it; OIDC upstreams always use it. Advanced. |
| `upstreams[].claims` | section |  | **Profile fields**. Which fields of the user info response hold the account ID and the profile. Only for type oauth2. [More](configuration.md#plain-oauth-20-providers-and-presets). |
| `upstreams[].claims.sub` | text |  | **Account ID field**. The field with the provider's stable, never reassigned ID for the account (a number or an opaque string). Never an email or a username, which can change hands. Required for type oauth2. Example: `id`. |
| `upstreams[].claims.email` | text |  | **Email field**. The field with the user's email address. Empty means the provider gives none (or emails_endpoint does). Example: `email`. |
| `upstreams[].claims.email_verified` | text |  | **Email verified field**. A true/false field that says whether the email is verified. Empty means the email counts as unverified and is dropped, unless trust_email is set. Example: `verified`. |
| `upstreams[].claims.name` | text |  | **Name field**. The field with the user's display name. Example: `name`. |
| `upstreams[].claims.picture` | text |  | **Picture field**. The field with the URL of the user's profile picture. Example: `avatar_url`. |
| `upstreams[].claims.preferred_username` | text |  | **Username field**. The field with the user's username, also used as the name when the name field is empty. Example: `login`. |
| `upstreams[].trust_email` | true or false |  | **Trust email**. Counts the mapped email as verified when the provider has no field that says so. Only for providers that return confirmed addresses alone: otherwise whoever holds an unverified address there could claim it here. Advanced. |
| `upstreams[].saml` | section |  | **SAML settings**. The settings of a type saml upstream, an external SAML 2.0 identity provider. [More](configuration.md#saml-identity-providers). |
| `upstreams[].saml.metadata_url` | text |  | **Metadata URL**. An https URL of the identity provider's SAML metadata (its endpoints and signing certificates), refreshed regularly. Set this or a metadata file, not both. Example: `https://idp.example.com/saml/metadata`. [More](saml.md#gatehouse-as-a-service-provider-saml-upstreams). |
| `upstreams[].saml.metadata_file` | text |  | **Metadata file**. A file with the identity provider's SAML metadata. A file you have checked pins the identity provider. Set this or a metadata URL, not both. Example: `/etc/gatehouse/idp-metadata.xml`. |
| `upstreams[].saml.metadata_signing_certificate_file` | text |  | **Metadata signing certificate file**. A certificate (PEM) the metadata must carry a valid signature from. Empty means the metadata needn't be signed. Example: `/etc/gatehouse/idp-metadata.crt`. Advanced. |
| `upstreams[].saml.metadata_refresh` | duration | `24h` | **Metadata refresh interval**. How often metadata from the metadata URL is fetched again. Only with a metadata URL. At least `5m`. Advanced. |
| `upstreams[].saml.idp_entity_id` | text |  | **Identity provider entity ID**. Picks the identity provider, by entity ID, in metadata that describes several. Empty when the metadata has only one. Example: `https://idp.example.com`. Advanced. |
| `upstreams[].saml.entity_id` | text |  | **Entity ID**. Gatehouse's entity ID at the identity provider, an absolute URI. Empty means <issuer>/saml/sp/<upstream id>, where Gatehouse's metadata for it is published. Example: `https://auth.example.com/saml/sp/corp`. Advanced. |
| `upstreams[].saml.require_signed` | text | `either` | **Required signatures**. What must carry the identity provider's signature: either (the response, or else every assertion), response, assertion or both. Unsigned responses are always refused. Advanced. |
| `upstreams[].saml.subject` | text |  | **Subject attribute**. The attribute holding the user's stable, never reassigned ID at the identity provider, never an email. Empty means the NameID, which must then not be transient. Example: `employeeID`. |
| `upstreams[].saml.email` | text |  | **Email attribute**. The attribute holding the user's email address. It is only taken as verified with trusted emails on. Example: `mail`. |
| `upstreams[].saml.name` | text |  | **Name attribute**. The attribute holding the user's display name. Example: `displayName`. |
| `upstreams[].saml.groups` | text |  | **Groups attribute**. The attribute holding the user's groups, kept as the groups upstream claim for claim mappers. Example: `memberOf`. [More](configuration.md#claim-mappers). |
| `upstreams[].saml.trust_email` | true or false |  | **Trust emails**. Counts the email attribute as a verified address. Only for identity providers that only ever assert addresses their users have confirmed; needs the email attribute. |
| `upstreams[].saml.sign_requests` | true or false | `true` | **Sign requests**. Signs the authentication requests sent to the identity provider. Advanced. |
| `upstreams[].saml.key_file` | text |  | **Service provider key file**. Gatehouse's own RSA key (PEM), which signs requests and decrypts assertions; set with its certificate file. Empty means saml-sp.key in signing.keys_dir, generated on first start. Example: `/etc/gatehouse/saml-sp.key`. Advanced. |
| `upstreams[].saml.certificate_file` | text |  | **Service provider certificate file**. The certificate (PEM) of the service provider key file, set together with it. Empty means saml-sp.crt in signing.keys_dir, generated on first start. Example: `/etc/gatehouse/saml-sp.crt`. Advanced. |
| `upstreams[].saml.previous_key_files` | list of text |  | **Previous key files**. Retired service provider keys (PEM files) still tried for decrypting assertions after a key rotation. Advanced. |
| `upstreams[].apple` | section |  | **Sign in with Apple**. The settings of a type apple upstream: the key Gatehouse signs its client secrets with. [More](configuration.md#sign-in-with-apple). |
| `upstreams[].apple.team_id` | text |  | **Team ID**. The 10-character ID of your Apple developer team, from the membership details of your developer account. Example: `DEF123GHIJ`. |
| `upstreams[].apple.key_id` | text |  | **Key ID**. The 10-character ID of the private key, shown beside the key in your developer account. Example: `ABC123DEFG`. |
| `upstreams[].apple.private_key` | text |  | **Private key**. The contents of the .p8 file Apple gave you with the key, for example from `${NAME}`. Line breaks don't matter. |
| `upstreams[].apple.private_key_file` | text |  | **Private key file**. The .p8 file itself, in place of private_key. Relative paths are from the config file's directory. Example: `/run/secrets/apple-signin.p8`. |

## `clients`: Clients

| Key | Type | Default | What it is |
|---|---|---|---|
| `clients` | list of sections |  | **Clients**. The apps that sign people in or get tokens: web apps, command-line tools, devices and services. [More](configuration.md#clients). |
| `clients[].client_id` | text |  | **Client ID**. The identifier the app sends as `client_id`. Unique in the realm, and not a URL: URL client IDs are client metadata documents. Example: `notes`. [More](configuration.md#clients). |
| `clients[].name` | text |  | **Name**. The app's name as people see it on the consent page and the account page. Empty means the client ID. Example: `Notes`. [More](configuration.md#clients). |
| `clients[].require_acr` | text |  | **Required ACR level**. The level from `acr.levels` that every sign-in to this app must reach. Users short of it are asked for a second factor. Empty requires none. Needs `acr` set up. [More](configuration.md#acr-levels-and-step-up). |
| `clients[].secret_hash` | text |  | **Secret hash**. The client secret's hash, `sha256:<hex>`, from `gatehouse secret`. Set this or the secret file for a confidential client; neither makes a public client. [More](configuration.md#clients). |
| `clients[].secret_file` | text |  | **Secret file**. A file holding the plaintext client secret, instead of the secret hash. Relative paths are from the config file's folder. Example: `secrets/notes-client`. [More](configuration.md#clients). |
| `clients[].redirect_uris` | list of text |  | **Redirect URIs**. Where the app may be sent back after sign-in, matched exactly. https, http on a loopback address, or a reverse-domain scheme (`com.example.app:/cb`). Required with the authorization_code grant. [More](configuration.md#clients). |
| `clients[].post_logout_redirect_uris` | list of text |  | **Post-logout redirect URIs**. Where the app may send people after they sign out at `/logout`, matched exactly. The same rules as redirect URIs. [More](configuration.md#clients). |
| `clients[].scopes` | list of text |  | **Extra scopes**. Scopes the app may request besides openid, profile, email, roles, offline_access and the scopes of the resource it asks for. [More](configuration.md#clients). |
| `clients[].resources` | list of text |  | **Resources**. The resource URLs the app may request tokens for (RFC 8707). Empty means any configured resource; client_credentials clients must list theirs. [More](configuration.md#clients). |
| `clients[].access` | section |  | **Who may sign in**. The access rule users must match to sign in to the app. Required for apps that sign people in (authorization code, device and CIBA grants). [More](configuration.md#roles-and-access-rules). |
| `clients[].access.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `clients[].access.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `clients[].access.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `clients[].access.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `clients[].access.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `clients[].first_party` | true or false |  | **First party**. Skips the consent page (and, with the device grant, the approval page after the code is entered). Consent is still shown for loopback redirect URIs. [More](configuration.md#clients). |
| `clients[].in_app_sign_in` | true or false |  | **In-app sign-in**. Lets the app sign people in on its own screens, without a browser: it collects their password and codes itself. Only for your own native apps; needs first party. [More](in-app-sign-in.md#turning-it-on). |
| `clients[].passkey_origins` | list of text |  | **Passkey origins**. Where the app's own passkey answers come from: `https://` and the passkey RP ID for Apple platforms, `android:apk-key-hash:` and the signing certificate's hash for Android. Empty means no passkeys in in-app sign-in. Advanced. [More](in-app-sign-in.md#passkeys). |
| `clients[].attestation` | section |  | **App attestation**. Asks for proof from the phone's platform that in-app sign-in is used by a genuine copy of the app, not by a script or a changed one. [More](in-app-sign-in.md#app-attestation). |
| `clients[].attestation.mode` | text | `required` | **Mode**. What happens without a valid attestation: required sends the sign-in to the browser, report only records it in the audit log. `required`: Required. In-app sign-in without a valid attestation goes to the browser. `report`: Report only. Nothing is refused; the audit log says which sign-ins had a valid one. [More](in-app-sign-in.md#app-attestation). |
| `clients[].attestation.apple_app_ids` | list of text |  | **Apple app IDs**. The app's IDs on Apple platforms, checked with App Attest: the team ID, a dot and the bundle ID. Example: `ABCDE12345.com.example.app`. [More](in-app-sign-in.md#apple). |
| `clients[].attestation.apple_development` | true or false |  | **Allow Apple development builds**. Also accepts builds run from Xcode. Only for testing: anyone on your team can make one. Advanced. [More](in-app-sign-in.md#apple). |
| `clients[].attestation.android_packages` | list of text |  | **Android packages**. The app's package names on Android, checked with hardware key attestation. Needs the signing certificates too. Example: `com.example.app`. [More](in-app-sign-in.md#android). |
| `clients[].attestation.android_certificates` | list of text |  | **Android signing certificates**. The SHA-256 fingerprints (hex) of the certificates the Android app may be signed with. With Play App Signing, that is Google's. [More](in-app-sign-in.md#android). |
| `clients[].attestation.jwks_uri` | text |  | **Attester JWKS URL**. An https URL with the public keys of a service of your own that checks the app and signs its client attestations. Alone or beside the platforms above. Example: `https://apps.example.com/jwks.json`. Advanced. [More](in-app-sign-in.md#your-own-attester). |
| `clients[].attestation.jwks` | any YAML |  | **Attester public keys**. Your own service's public keys inline, as a JWK Set (JSON or YAML), instead of a URL. Advanced. [More](in-app-sign-in.md#your-own-attester). |
| `clients[].theme` | text |  | **Theme**. The theme for this app's sign-in pages, by name. Empty means the resource's theme, then `ui.theme`. Example: `notes`. [More](theming.md#choosing-a-theme). |
| `clients[].signing_alg` | text |  | **Signing algorithm**. Signs this app's ID tokens, and its access tokens when no resource is requested. Empty means `signing.default`. Example: `EdDSA`. [More](signing.md#choosing-per-client-or-resource). |
| `clients[].grant_types` | list of text |  | **Grant types**. The grants the app may use: authorization_code, refresh_token, client_credentials, token exchange, device_code and CIBA. Empty means authorization_code and refresh_token. [More](configuration.md#service-clients-client-credentials). |
| `clients[].token_exchange` | section |  | **Token exchange**. Which tokens this app may exchange, and for which resources (RFC 8693). Nothing is exchanged unless this allows it. [More](configuration.md#token-exchange). |
| `clients[].token_exchange.from_clients` | list of text |  | **From clients**. The client IDs whose users' tokens this client may exchange for new ones. Required: each must be a configured client. [More](configuration.md#token-exchange). |
| `clients[].token_exchange.resources` | list of text |  | **For resources**. The resource URLs the new tokens may be for. Required: each must be a configured resource, and in the client's resources when it lists any. |
| `clients[].token_exchange.impersonation` | true or false |  | **Impersonation**. Allows an exchange without an actor_token. The new token is then the user's own, with no act claim saying this client acts for them. Advanced. |
| `clients[].token_endpoint_auth_method` | text |  | **Authentication method**. How the app authenticates at the token endpoint: none, client_secret_basic, client_secret_post, private_key_jwt, tls_client_auth or self_signed_tls_client_auth. Empty means chosen from what else is set. Advanced. [More](configuration.md#client-authentication). |
| `clients[].jwks` | any YAML |  | **Public keys**. The app's public keys inline, as a JWK Set (JSON or YAML), for private_key_jwt and self_signed_tls_client_auth. Set this or the JWKS URL. Advanced. [More](configuration.md#client-authentication). |
| `clients[].jwks_uri` | text |  | **JWKS URL**. An https URL where the app publishes its public keys, instead of inline keys. Example: `https://app.example.com/.well-known/jwks.json`. Advanced. [More](configuration.md#client-authentication). |
| `clients[].tls_client_auth_subject_dn` | text |  | **Certificate subject DN**. For tls_client_auth, the subject DN the app's certificate must have (`CN=worker,O=Example`). Set exactly one certificate identity. Needs `mtls` set up. Example: `CN=worker,O=Example`. Advanced. [More](configuration.md#client-authentication). |
| `clients[].tls_client_auth_san_dns` | text |  | **Certificate DNS name**. For tls_client_auth, a DNS name the app's certificate must carry as a subject alternative name. Set exactly one certificate identity. Needs `mtls` set up. Example: `worker.example.com`. Advanced. [More](configuration.md#client-authentication). |
| `clients[].tls_client_auth_san_uri` | text |  | **Certificate URI**. For tls_client_auth, a URI the app's certificate must carry as a subject alternative name. Set exactly one certificate identity. Needs `mtls` set up. Example: `https://worker.example.com`. Advanced. [More](configuration.md#client-authentication). |
| `clients[].tls_client_auth_san_ip` | text |  | **Certificate IP address**. For tls_client_auth, an IP address the app's certificate must carry as a subject alternative name. Set exactly one certificate identity. Needs `mtls` set up. Example: `192.0.2.10`. Advanced. [More](configuration.md#client-authentication). |
| `clients[].tls_client_auth_san_email` | text |  | **Certificate email**. For tls_client_auth, an email address the app's certificate must carry as a subject alternative name. Set exactly one certificate identity. Needs `mtls` set up. Example: `worker@example.com`. Advanced. [More](configuration.md#client-authentication). |
| `clients[].tls_client_certificate_bound_access_tokens` | true or false |  | **Certificate-bound tokens**. Binds the app's access tokens to the TLS certificate it presents at the token endpoint (RFC 8705). Every token request must then carry one. Needs `mtls` set up. Advanced. [More](configuration.md#client-authentication). |
| `clients[].require_pushed_authorization_requests` | true or false |  | **Require pushed requests**. Accepts the app's authorization requests only through the pushed authorization request endpoint (RFC 9126). Advanced. [More](configuration.md#authorization-request-hardening). |
| `clients[].require_signed_request_object` | true or false |  | **Require signed requests**. Accepts the app's authorization requests only as a request object signed with one of its keys (RFC 9101). Needs public keys or a JWKS URL. Advanced. [More](configuration.md#authorization-request-hardening). |
| `clients[].dpop_bound_access_tokens` | true or false |  | **Require DPoP**. Refuses the app's token requests without a DPoP proof (RFC 9449), so all its access tokens are bound to its key. Advanced. [More](configuration.md#authorization-request-hardening). |
| `clients[].backchannel_logout_uri` | text |  | **Back-channel logout URL**. Where the app is sent a logout token when a sign-in to it ends. https, or http on a loopback address. Needs the authorization_code grant. Example: `https://notes.example.com/backchannel-logout`. [More](configuration.md#back-channel-logout). |
| `clients[].backchannel_logout_session_required` | true or false |  | **Logout needs session**. Sends the app only logout tokens that name a session (sid), not those that end all of a user's sign-ins at once. Advanced. [More](configuration.md#back-channel-logout). |
| `clients[].backchannel_token_delivery_mode` | text | `poll` | **CIBA delivery mode**. How a CIBA app learns the user decided: poll (it asks the token endpoint) or ping (it is notified). Push is not supported. [More](configuration.md#ciba-sign-in-requests). |
| `clients[].backchannel_client_notification_endpoint` | text |  | **CIBA notification URL**. Where a ping mode CIBA app is notified that the user decided. https, or http on a loopback address. Example: `https://helpdesk.example.com/ciba-ping`. [More](configuration.md#ciba-sign-in-requests). |
| `clients[].ciba_require_recent_login` | true or false |  | **CIBA needs recent sign-in**. The user can approve this app's CIBA requests only within `account.reauth_window` of signing in, so an unattended signed-in browser can't. [More](configuration.md#ciba-sign-in-requests). |
| `clients[].ciba_require_mfa` | true or false |  | **CIBA needs a second factor**. The user can approve this app's CIBA requests only from a sign-in with a second factor or a passkey. [More](configuration.md#ciba-sign-in-requests). |
| `clients[].roles` | mapping of names to sections |  | **Client roles**. The app's own roles, by name, each with an access rule. They go in its tokens' resource_access claim, under its client ID, with the roles scope. [More](configuration.md#client-and-resource-roles). |
| `clients[].roles.*.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `clients[].roles.*.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `clients[].roles.*.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `clients[].roles.*.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `clients[].roles.*.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `clients[].roles.*.includes` | list of text |  | **Included roles**. Other roles in the same set that everyone with this role also has ("admin" includes "editor"). Each must be defined, and roles can't include each other in a cycle. [More](configuration.md#roles-and-access-rules). |
| `clients[].groups_claim` | text |  | **Groups claim**. Lets the app ask for the groups scope, which puts the user's groups in its tokens: names (every group, inherited ones too) or paths (/parent/child). Empty: no groups scope. [More](configuration.md#groups). |
| `clients[].claims` | list of sections |  | **Claims**. Extra claims for the app's tokens, each from a user attribute, the user's groups, an upstream claim or a fixed value. [More](configuration.md#claim-mappers). |
| `clients[].claims[].claim` | text |  | **Claim name**. The name of the claim to add to the tokens. Letters, digits and _ . : -; claims Gatehouse sets itself (sub, email, roles and the like) can't be mapped. Example: `department`. [More](configuration.md#claim-mappers). |
| `clients[].claims[].attribute` | text |  | **User attribute**. The custom user attribute whose value the claim carries. Set exactly one of attribute, groups, upstream_claim and value. Example: `department`. |
| `clients[].claims[].groups` | text |  | **Groups**. Makes the claim the user's groups: `names` (every group they are in, inherited ones too) or `paths` (the groups they are a member of, as /parent/child). |
| `clients[].claims[].upstream_claim` | text |  | **Upstream claim**. A claim the identity provider sent at the user's latest sign-in through it (from the ID token, or a plain OAuth 2.0 provider's user info). Example: `hd`. |
| `clients[].claims[].upstream` | text |  | **Upstream**. The ID of the one upstream whose upstream_claim to read. Empty means any upstream the user signed in through. Only with upstream_claim. Example: `google`. |
| `clients[].claims[].value` | any YAML |  | **Constant value**. A fixed value for the claim: a string, number, boolean or list of strings. |
| `clients[].claims[].scope` | text |  | **Only with scope**. Adds the claim only to tokens with this scope granted. List the scope in the client's (or resource's) scopes so it can be asked for; empty means always. Example: `hr`. Advanced. |
| `clients[].claims[].tokens` | list of text |  | **Tokens**. Where the claim goes: id_token, access_token and userinfo. Empty means all three for a client; a resource's claims go in its access tokens only. Advanced. |
| `clients[].organization` | text |  | **Organization sign-in**. `required` makes every sign-in for one of the user's organizations; `optional`, only when the request names one or asks for the organization scope. Empty means no organization sign-in. Needs `organizations` set up. [More](configuration.md#organizations). |
| `clients[].pkce` | text | `required` | **PKCE**. Whether the app's authorization requests must carry a PKCE (S256) challenge: required or optional. Only a confidential app may make it optional, and a challenge it sends is still checked. `required`: Required. Every authorization request carries a PKCE (S256) challenge. `optional`: Optional. For a confidential app that can't send a challenge. One it does send is still checked. Advanced. [More](configuration.md#pkce). |

## `resources`: Resources

| Key | Type | Default | What it is |
|---|---|---|---|
| `resources` | list of sections |  | **Resources**. The APIs apps get access tokens for. Each URL becomes its tokens' audience. [More](configuration.md#resources). |
| `resources[].url` | text |  | **URL**. The API's URL, which becomes its access tokens' audience (aud). https, or http for localhost only, with no query or fragment; the scheme and host are lower-cased. Example: `https://api.example.com/notes`. [More](configuration.md#resources). |
| `resources[].name` | text |  | **Name**. The API's name as people see it on the consent page. Empty means the URL. Example: `Notes API`. [More](configuration.md#resources). |
| `resources[].scopes` | list of text |  | **Scopes**. The scopes apps may request for this API. A request for the API that asks for no scopes gets all of them. [More](configuration.md#resources). |
| `resources[].access` | section |  | **Who may get tokens**. The access rule users must match to get tokens for this API. Required. [More](configuration.md#roles-and-access-rules). |
| `resources[].access.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `resources[].access.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `resources[].access.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `resources[].access.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `resources[].access.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `resources[].theme` | text |  | **Theme**. The theme for sign-ins to this API, by name, when the app sets none. Empty means `ui.theme`. Example: `notes`. [More](theming.md#choosing-a-theme). |
| `resources[].require_acr` | text |  | **Required ACR level**. The level from `acr.levels` a sign-in must reach to get tokens for this API. Users short of it are asked for a second factor. Empty requires none. Needs `acr` set up. [More](configuration.md#acr-levels-and-step-up). |
| `resources[].signing_alg` | text |  | **Signing algorithm**. Signs access tokens for this API. Empty means `signing.default`. Example: `RS256`. [More](signing.md#choosing-per-client-or-resource). |
| `resources[].introspection` | section |  | **Introspection credentials**. A client ID and secret the API's server uses to call the introspection endpoint (RFC 7662). It then sees only tokens issued for this API. [More](resource-servers.md#introspection). |
| `resources[].introspection.client_id` | text |  | **Introspection client ID**. The client ID the resource server authenticates with at the introspection endpoint. Unique, not a URL and not any client's ID. Example: `notes-api`. [More](resource-servers.md#introspection). |
| `resources[].introspection.secret_hash` | text |  | **Secret hash**. The SHA-256 hash of the resource server's secret, as `gatehouse secret` prints it ("sha256:" and hex). Set this or secret_file. |
| `resources[].introspection.secret_file` | text |  | **Secret file**. A file holding the resource server's secret itself, in place of secret_hash. Only in the config file; relative paths are from its directory. Example: `/run/secrets/notes-api-secret`. |
| `resources[].roles` | mapping of names to sections |  | **Resource roles**. The API's own roles, by name, each with an access rule. They go in its access tokens' resource_access claim, under its URL, with the roles scope. [More](configuration.md#client-and-resource-roles). |
| `resources[].roles.*.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `resources[].roles.*.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `resources[].roles.*.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `resources[].roles.*.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `resources[].roles.*.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `resources[].roles.*.includes` | list of text |  | **Included roles**. Other roles in the same set that everyone with this role also has ("admin" includes "editor"). Each must be defined, and roles can't include each other in a cycle. [More](configuration.md#roles-and-access-rules). |
| `resources[].claims` | list of sections |  | **Claims**. Extra claims for the API's access tokens, each from a user attribute, the user's groups, an upstream claim or a fixed value. [More](configuration.md#claim-mappers). |
| `resources[].claims[].claim` | text |  | **Claim name**. The name of the claim to add to the tokens. Letters, digits and _ . : -; claims Gatehouse sets itself (sub, email, roles and the like) can't be mapped. Example: `department`. [More](configuration.md#claim-mappers). |
| `resources[].claims[].attribute` | text |  | **User attribute**. The custom user attribute whose value the claim carries. Set exactly one of attribute, groups, upstream_claim and value. Example: `department`. |
| `resources[].claims[].groups` | text |  | **Groups**. Makes the claim the user's groups: `names` (every group they are in, inherited ones too) or `paths` (the groups they are a member of, as /parent/child). |
| `resources[].claims[].upstream_claim` | text |  | **Upstream claim**. A claim the identity provider sent at the user's latest sign-in through it (from the ID token, or a plain OAuth 2.0 provider's user info). Example: `hd`. |
| `resources[].claims[].upstream` | text |  | **Upstream**. The ID of the one upstream whose upstream_claim to read. Empty means any upstream the user signed in through. Only with upstream_claim. Example: `google`. |
| `resources[].claims[].value` | any YAML |  | **Constant value**. A fixed value for the claim: a string, number, boolean or list of strings. |
| `resources[].claims[].scope` | text |  | **Only with scope**. Adds the claim only to tokens with this scope granted. List the scope in the client's (or resource's) scopes so it can be asked for; empty means always. Example: `hr`. Advanced. |
| `resources[].claims[].tokens` | list of text |  | **Tokens**. Where the claim goes: id_token, access_token and userinfo. Empty means all three for a client; a resource's claims go in its access tokens only. Advanced. |

## `roles`: Roles

| Key | Type | Default | What it is |
|---|---|---|---|
| `roles` | mapping of names to sections |  | **Roles**. The realm's roles, by name, each with an access rule. They go in every access token's roles claim. [More](configuration.md#roles-and-access-rules). |
| `roles.*.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `roles.*.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `roles.*.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `roles.*.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `roles.*.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `roles.*.includes` | list of text |  | **Included roles**. Other roles in the same set that everyone with this role also has ("admin" includes "editor"). Each must be defined, and roles can't include each other in a cycle. [More](configuration.md#roles-and-access-rules). |

## `groups`: Groups

| Key | Type | Default | What it is |
|---|---|---|---|
| `groups` | list of sections |  | **Groups**. Groups of users that access rules and roles can name, with their members given by a rule. [More](configuration.md#groups). |
| `groups[].name` | text |  | **Group name**. The group's name, which rules, roles and the groups claim use. Letters, digits and _ . - (up to 64), unique in the realm: nesting doesn't qualify it. Example: `staff`. [More](configuration.md#groups). |
| `groups[].description` | text |  | **Description**. A short note on who the group is for, shown in the admin console. Up to 512 characters. Example: `Everyone at Example`. |
| `groups[].parent` | text |  | **Parent group**. Another configured group to nest this one under: its members are members of the parent too. Groups nest at most 8 deep; empty is a top-level group. [More](configuration.md#groups). |
| `groups[].members` | section |  | **Members**. The access rule that says who is in the group: emails, domains, subjects or any_user. It can't name other groups: nest the group under a parent instead. [More](configuration.md#roles-and-access-rules). |
| `groups[].members.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `groups[].members.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `groups[].members.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `groups[].members.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `groups[].members.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |

## `attributes`: User attributes

| Key | Type | Default | What it is |
|---|---|---|---|
| `attributes` | list of sections |  | **User attributes**. Custom fields kept for each user, set by admins and, where allowed, by the users themselves. [More](configuration.md#custom-user-attributes). |
| `attributes[].name` | text |  | **Attribute name**. The key the attribute's values are kept under, which claim mappers and the admin API use. Lowercase letters, digits and _, starting with a letter. Example: `department`. [More](configuration.md#custom-user-attributes). |
| `attributes[].type` | text | `string` | **Value type**. What kind of value the attribute holds: string, bool, int or string_list (a list of strings). |
| `attributes[].label` | text |  | **Display label**. What the account page and the sign-up form call the attribute. Empty means its name. Example: `Department`. |
| `attributes[].description` | text |  | **Description**. A line of help shown with the attribute on the account page and the sign-up form. Example: `As in the staff directory`. |
| `attributes[].user_editable` | true or false |  | **Editable by users**. Shows the attribute on the account page, where users can change their own value. Off means only admins set it (admin API, CLI). |
| `attributes[].required_at_signup` | true or false |  | **Required at sign-up**. Asks for the attribute on the sign-up form and refuses a sign-up without it. Needs user_editable. |
| `attributes[].pattern` | text |  | **Format pattern**. A regular expression (RE2 syntax) each string, or each list item, must match in full. Only for string and string_list attributes; empty allows any value. Example: `[a-z]+`. Advanced. |
| `attributes[].max_length` | whole number | `256` | **Maximum length**. The longest a string, or each list item, may be. From `1` to `4096`. Unit: characters. Advanced. |
| `attributes[].max_items` | whole number | `20` | **Maximum items**. The most items a string_list attribute may hold. From `1` to `100`. Unit: items. Advanced. |

## `organizations`: Organizations

| Key | Type | Default | What it is |
|---|---|---|---|
| `organizations` | section |  | **Organizations**. Business customers in the realm, each with its members, roles and email domains. [More](organizations.md). |
| `organizations.enabled` | true or false |  | **Organizations**. Turns on organizations, business customers with their own members, roles, invitations and email domains. Clients that sign people in to one need it. [More](organizations.md). |
| `organizations.roles` | list of text |  | **Custom organization roles**. Extra roles members of an organization can have, besides owner, admin and member, which always exist. Letters, digits and _ . : -. [More](configuration.md#organizations). |

## `cimd`: Client metadata documents

| Key | Type | Default | What it is |
|---|---|---|---|
| `cimd` | section |  | **Client metadata documents**. Apps whose client ID is an `https://` URL, registered by the document at that URL. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.enabled` | true or false |  | **Client metadata documents**. Treats an `https://` client ID as a client metadata document, fetched from its URL. On when allowed hosts are listed. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.allowed_hosts` | list of text |  | **Allowed hosts**. The hosts whose client metadata documents Gatehouse will fetch. Empty means none, which turns the feature off. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.redirect_hosts` | list of text |  | **Extra redirect hosts**. Hosts these apps' redirect URIs may use besides the client ID's own host. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.allow_loopback_redirects` | true or false | `true` | **Allow loopback redirects**. Lets these apps use loopback redirect URIs, as native apps and command-line tools do. Consent is always asked for them. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.consent_skip_hosts` | list of text |  | **Hosts that skip consent**. Apps whose client ID is on one of these hosts are treated as first party and skip the consent page, except with loopback redirects. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.max_bytes` | whole number | `16384` | **Largest document**. The most a metadata document may hold; a bigger one is refused. Unit: bytes. Advanced. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.timeout` | duration | `5s` | **Fetch timeout**. How long one fetch of a metadata document may take. Advanced. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.cache_min` | duration | `5m` | **Shortest cache time**. The least time a fetched document is kept, whatever its Cache-Control max-age says. Advanced. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.cache_max` | duration | `24h` | **Longest cache time**. The most time a fetched document is kept before it is fetched again, whatever its Cache-Control max-age says. Advanced. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.negative_cache` | duration | `1m` | **Failure cache time**. How long a document that couldn't be fetched or was refused is remembered before it is tried again. Advanced. [More](configuration.md#cimd-client-metadata-documents). |
| `cimd.theme` | text |  | **Theme**. The theme for these apps' sign-in pages, by name. Empty means `ui.theme`. Example: `default`. [More](configuration.md#cimd-client-metadata-documents). |

## `dcr`: Dynamic client registration

| Key | Type | Default | What it is |
|---|---|---|---|
| `dcr` | section |  | **Dynamic client registration**. Lets apps register themselves at `/register`. [More](configuration.md#dcr-dynamic-client-registration). |
| `dcr.enabled` | true or false |  | **Dynamic client registration**. Serves `<issuer>/register` (RFC 7591), where anyone can register an app. Prefer client metadata documents where you can. [More](configuration.md#dcr-dynamic-client-registration). |
| `dcr.redirect_hosts` | list of text |  | **Redirect hosts**. The hosts registered apps' https redirect URIs may use. Empty means only loopback redirects can register. [More](configuration.md#dcr-dynamic-client-registration). |
| `dcr.allow_loopback_redirects` | true or false | `true` | **Allow loopback redirects**. Lets registered apps use loopback redirect URIs, as native apps and command-line tools do. [More](configuration.md#dcr-dynamic-client-registration). |
| `dcr.max_clients` | whole number | `50` | **Registered app limit**. The most registered apps the realm keeps, at most half of them not yet used. At the limit, a registration replaces the oldest unused app that is over 30 minutes old. Unit: apps. Advanced. [More](configuration.md#dcr-dynamic-client-registration). |

## `tokens`: Tokens and sessions

| Key | Type | Default | What it is |
|---|---|---|---|
| `tokens` | section |  | **Tokens and sessions**. How long tokens, codes and browser sessions last. [More](configuration.md#tokens). |
| `tokens.access_ttl` | duration | `10m` | **Access token lifetime**. How long an access token works. [More](configuration.md#tokens). |
| `tokens.id_token_ttl` | duration | `10m` | **ID token lifetime**. How long an ID token is valid (its exp). [More](configuration.md#tokens). |
| `tokens.refresh_sliding_ttl` | duration | `336h` | **Refresh token idle time**. How long a refresh token works without being used. Must not be longer than the refresh token lifetime. [More](configuration.md#tokens). |
| `tokens.refresh_absolute_ttl` | duration | `2160h` | **Refresh token lifetime**. The most time a grant's refresh tokens keep working, however often they are used. [More](configuration.md#tokens). |
| `tokens.code_ttl` | duration | `2m` | **Authorization code lifetime**. How long an authorization code can be exchanged for tokens. Advanced. [More](configuration.md#tokens). |
| `tokens.device_code_ttl` | duration | `10m` | **Device code lifetime**. How long a device authorization (RFC 8628) waits for the user to enter the code. [More](configuration.md#tokens). |
| `tokens.ciba_request_ttl` | duration | `5m` | **CIBA request lifetime**. How long a CIBA sign-in request waits for the user, and the most an app's requested_expiry may ask for. [More](configuration.md#tokens). |
| `tokens.interaction_ttl` | duration | `15m` | **Sign-in page lifetime**. How long a sign-in or consent page stays usable once opened. Advanced. [More](configuration.md#tokens). |
| `tokens.session_idle_ttl` | duration | `24h` | **Session idle time**. How long a browser session lasts without being used. [More](configuration.md#tokens). |
| `tokens.session_max_ttl` | duration | `336h` | **Session lifetime**. The most time a browser session lasts, however often it is used. [More](configuration.md#tokens). |

## `ui`: User interface

| Key | Type | Default | What it is |
|---|---|---|---|
| `ui` | section |  | **User interface**. Where the UI and its themes come from, and the default theme. [More](configuration.md#ui). |
| `ui.dir` | text |  | **Custom UI folder**. Serves your own build of the UI from this folder instead of the embedded one. Relative paths are from the config file's folder. Example: `ui/dist`. Advanced. [More](theming.md#replacing-the-ui). |
| `ui.themes_dir` | text |  | **Themes folder**. The folder holding your theme folders (`<name>/theme.json`, a logo, extra CSS). Relative paths are from the config file's folder. Example: `themes`. [More](theming.md#choosing-a-theme). |
| `ui.theme` | text | `default` | **Default theme**. The theme for pages and emails, by name, when the app or API sets none. [More](theming.md#choosing-a-theme). |

## `rate_limits`: Rate limits

| Key | Type | Default | What it is |
|---|---|---|---|
| `rate_limits` | section |  | **Rate limits**. How many requests each client address may make per minute, by endpoint. Server-wide. [More](configuration.md#rate-limits). |
| `rate_limits.authorize` | whole number | `60` | **Authorize limit**. Requests per client address per minute to `/authorize`, upstream sign-in and callback, `/resume` and `/account`. Unit: requests per minute. Advanced. [More](configuration.md#rate-limits). |
| `rate_limits.token` | whole number | `120` | **Token limit**. Requests per client address per minute to `/token`, `/revoke`, `/introspect`, `/device_authorization` and `/bc-authorize`. Unit: requests per minute. Advanced. [More](configuration.md#rate-limits). |
| `rate_limits.api` | whole number | `120` | **API limit**. Requests per client address per minute to the UI's JSON API, `/userinfo`, `/logout` and the admin API. Unit: requests per minute. Advanced. [More](configuration.md#rate-limits). |
| `rate_limits.register` | whole number | `10` | **Registration limit**. Requests per client address per minute to `/register`. Unit: requests per minute. Advanced. [More](configuration.md#rate-limits). |
| `rate_limits.login` | whole number | `20` | **Sign-in limit**. Requests per client address per minute for passwords, second factors, passkeys, sign-up, email links, password changes and device codes. Unit: requests per minute. Advanced. [More](configuration.md#rate-limits). |
| `rate_limits.scim` | whole number | `600` | **SCIM limit**. Requests per client address per minute to the SCIM provisioning API. Unit: requests per minute. Advanced. [More](configuration.md#rate-limits). |

## `admin`: Admin

| Key | Type | Default | What it is |
|---|---|---|---|
| `admin` | section |  | **Admin**. The admin API's token, the admin console, and where runtime changes are kept. [More](configuration.md#admin). |
| `admin.token_hash` | text |  | **Admin token hash**. The admin API's bearer token, hashed: `sha256:<hex>` from `gatehouse secret`. Set this or the token file; without either, the API takes only console sessions. [More](configuration.md#admin). |
| `admin.token_file` | text |  | **Admin token file**. A file holding the plaintext admin token, instead of the token hash. Relative paths are from the config file's folder. Example: `secrets/admin-token`. [More](configuration.md#admin). |
| `admin.runtime_config` | true or false |  | **Runtime entries in the database**. `true` keeps clients, resources and roles made in the console, API or CLI in the database; `false` writes them to the config file and ignores the database's. Left out, they go in the file and the database's still work. Advanced. [More](admin.md#clients-resources-and-roles). |
| `admin.console` | section |  | **Admin console**. Who may use the admin web console (`<issuer>/admin/`), and at which level. The console is on when any of its rules is set. [More](admin.md#admin-console). |
| `admin.console.access` | section |  | **Console admins**. An access rule naming who gets the admin console at the admin level: everything the admin API does. Any rule turns the console on. [More](admin.md#admin-console). |
| `admin.console.access.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `admin.console.access.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `admin.console.access.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `admin.console.access.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `admin.console.access.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `admin.console.operators` | section |  | **Console operators**. An access rule naming who gets the console at the operator level: support work such as disabling, unlocking, reset links, second factors and sessions. |
| `admin.console.operators.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `admin.console.operators.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `admin.console.operators.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `admin.console.operators.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `admin.console.operators.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `admin.console.viewers` | section |  | **Console viewers**. An access rule naming who gets the console read-only. |
| `admin.console.viewers.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `admin.console.viewers.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `admin.console.viewers.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `admin.console.viewers.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `admin.console.viewers.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `admin.console.require_mfa` | true or false | `true` | **Require a second factor**. Admits only console sessions signed in with a second factor or a passkey. |
| `admin.console.reauth_window` | duration |  | **Re-authentication window**. How recent a sign-in the console's sensitive changes need. Empty or 0 uses account.reauth_window. Advanced. |
| `admin.console.impersonation` | section |  | **Impersonation**. Lets support staff sign in as a user for a while, from the console. Off unless set; it needs a console rule. [More](admin.md#impersonation). |
| `admin.console.impersonation.access` | section |  | **Who may impersonate**. An access rule naming the console users, of any level, who may sign in as a user. Required; it can't be every user. |
| `admin.console.impersonation.access.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `admin.console.impersonation.access.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `admin.console.impersonation.access.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `admin.console.impersonation.access.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `admin.console.impersonation.access.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `admin.console.impersonation.ttl` | duration | `15m` | **Impersonation length**. How long one impersonation lasts. From `1m` to `1h`. |
| `admin.console.impersonation.notify_user` | true or false | `true` | **Email the user**. Emails the user when someone starts impersonating them. |
| `admin.console.impersonation.allow_admins` | true or false |  | **Impersonate console users**. Allows impersonating users who have console access themselves. |

## `local`: Password accounts

| Key | Type | Default | What it is |
|---|---|---|---|
| `local` | section |  | **Password accounts**. Accounts kept in Gatehouse itself: sign-up, throttling, email links and passwordless sign-in by email. [More](configuration.md#local-accounts). |
| `local.enabled` | true or false | `true` | **Password accounts**. Lets people sign in with a password to accounts kept in Gatehouse itself. [More](configuration.md#local-accounts). |
| `local.signup` | text | `invite` | **Sign-up**. Who may create an account: `invite` (only admins, with the CLI or the admin API), `domains` (anyone with a verified address at a sign-up domain) or `open` (anyone). `invite`: Invite only. Only admins create accounts, from the console, the CLI or the admin API. `domains`: Email domains. Anyone with a verified address at one of the sign-up domains can create an account. Needs email. `open`: Open. Anyone can create an account. [More](configuration.md#local-accounts). |
| `local.signup_domains` | list of text |  | **Sign-up domains**. The email domains people may sign up with when sign-up is `domains` (`example.com`). Needs email, since the address must be verified. [More](configuration.md#local-accounts). |
| `local.require_verified_email` | true or false |  | **Require a verified email**. Refuses password sign-in until the account's email address is verified. Needs email; left out, it is on exactly when email is set up. [More](configuration.md#local-accounts). |
| `local.password_min_length` | whole number | `10` | **Minimum password length (old name)**. The older name of `passwords.min_length`; set one or the other. At least `8`. Unit: characters. Advanced. [More](configuration.md#passwords). |
| `local.max_failed_logins` | whole number | `5` | **Wrong passwords per network**. How many wrong passwords an account takes from one network before password sign-in from there pauses. Ten times as many from everywhere pause sign-in from new networks too. Unit: attempts. [More](configuration.md#local-accounts). |
| `local.lockout` | duration | `15m` | **Pause after wrong passwords**. How long password sign-in stays paused once the wrong password limit is reached, and how long wrong guesses are counted for. [More](security.md#lockout). |
| `local.notify_user` | true or false | `true` | **Email the owner about guessing**. Emails the account's owner when guessing pauses password sign-in from new networks, or a day's wrong passwords reach the alert level. [More](configuration.md#local-accounts). |
| `local.link_ttl` | duration | `24h` | **Email link lifetime**. How long verification, email change and admin reset links work. [More](configuration.md#local-accounts). |
| `local.reset_ttl` | duration | `1h` | **Password reset link lifetime**. How long a forgot-password link works. [More](configuration.md#local-accounts). |
| `local.invite_ttl` | duration | `168h` | **Invite link lifetime**. How long an invitation link works, for accounts and organizations. [More](configuration.md#local-accounts). |
| `local.email_code` | section |  | **Email code sign-in**. Passwordless sign-in with a one-time code sent by email. Needs email. [More](configuration.md#local-accounts). |
| `local.email_code.enabled` | true or false |  | **Email code sign-in**. Adds "Email me a code" to the sign-in page: people sign in with a one-time code sent to their address. Needs local accounts and email (SMTP, SendGrid or Twilio Email). [More](configuration.md#local-accounts). |
| `local.email_code.ttl` | duration | `10m` | **Code lifetime**. How long an emailed code works. From `1m` to `1h`. Advanced. |
| `local.email_code.length` | whole number | `6` | **Code length**. How many digits an emailed code has. From `6` to `8`. Unit: digits. Advanced. |
| `local.email_code.second_factor` | true or false |  | **Email code as second factor**. Also offers an emailed code as the second step after a password, counting toward a second factor that policy or an ACR level requires. It is weaker than an authenticator app or a passkey: a mailbox usually resets the password too. [More](security.md). |
| `local.email_code.signup` | true or false |  | **Sign-up by email code**. Lets someone new sign up with an emailed code (or link) alone, without choosing a password. Follows sign-up: nobody new with `invite`, only the sign-up domains with `domains`. Needs email codes or magic links on. [More](configuration.md#sign-up-without-a-password). |
| `local.magic_link` | section |  | **Magic link sign-in**. Adds a sign-in link to the email code's email; it signs in only in the browser that asked. Needs email. [More](configuration.md#local-accounts). |
| `local.magic_link.enabled` | true or false |  | **Magic link sign-in**. Puts a sign-in link in the sign-in email, which works only in the browser that asked for it. Needs local accounts and email (SMTP, SendGrid or Twilio Email). [More](configuration.md#local-accounts). |
| `local.magic_link.ttl` | duration | `15m` | **Link lifetime**. How long an emailed sign-in link works. From `1m` to `1h`. Advanced. |

## `passkeys`: Passkeys

| Key | Type | Default | What it is |
|---|---|---|---|
| `passkeys` | section |  | **Passkeys**. Sign-in with passkeys (WebAuthn), on their own or as a second factor. [More](configuration.md#passkeys). |
| `passkeys.enabled` | true or false | `true` | **Passkeys**. Lets people sign in with a passkey, and use one as a second factor. Turn it off for an issuer that is an IP address. [More](configuration.md#passkeys). |
| `passkeys.rp_id` | text |  | **Relying party ID**. The domain passkeys are bound to: the issuer's host or a parent domain of it. Empty means the issuer's host. Example: `auth.example.com`. Advanced. [More](configuration.md#passkeys). |
| `passkeys.rp_name` | text | `Gatehouse` | **Relying party name**. The name passkey prompts show; it is also the name in email subjects. [More](configuration.md#passkeys). |

## `account`: Account page

| Key | Type | Default | What it is |
|---|---|---|---|
| `account` | section |  | **Account page**. What people may change on their own account. [More](configuration.md#account). |
| `account.allow_delete` | true or false | `true` | **Allow account deletion**. Lets people delete their own account on the account page. [More](configuration.md#account). |
| `account.allow_link` | true or false | `true` | **Allow linking providers**. Lets people add upstream provider sign-ins to their account. [More](configuration.md#account). |
| `account.reauth_window` | duration | `10m` | **Re-authentication window**. Sensitive changes on the account page need a sign-in this recent; an older one is asked to sign in again. [More](configuration.md#account). |

## `smtp`: SMTP

| Key | Type | Default | What it is |
|---|---|---|---|
| `smtp` | section |  | **SMTP**. Sends email through a mail server. Configure one of SMTP, SendGrid and Twilio Email; without any, admins hand out links. [More](configuration.md#smtp). |
| `smtp.host` | text |  | **SMTP host**. The mail server Gatehouse sends email through. Setting it turns email on. Example: `smtp.example.com`. [More](configuration.md#smtp). |
| `smtp.port` | whole number |  | **SMTP port**. The mail server's port. Empty means 587 with starttls, 465 with tls and 25 with none. [More](configuration.md#smtp). |
| `smtp.username` | text |  | **SMTP user name**. The user name to sign in to the mail server with. Empty sends without signing in. Example: `gatehouse@example.com`. [More](configuration.md#smtp). |
| `smtp.password` | text |  | **SMTP password**. The password for the SMTP user name. Use `${NAME}` or the password file to keep it out of the config file. [More](configuration.md#smtp). |
| `smtp.password_file` | text |  | **SMTP password file**. A file holding the SMTP password, instead of the password. Relative paths are from the config file's folder. Example: `secrets/smtp-password`. [More](configuration.md#smtp). |
| `smtp.from` | text |  | **Sender**. The address emails come from, with a display name if you like. Required. Example: `Gatehouse <gatehouse@example.com>`. [More](configuration.md#smtp). |
| `smtp.tls` | text | `starttls` | **SMTP TLS**. `starttls`, `tls` (implicit TLS, usually port 465) or `none` (for a relay on the same machine only). `starttls`: STARTTLS. Connects in plain text, then upgrades to TLS. Usually port 587. `tls`: TLS from the start. Encrypted from the first byte. Usually port 465. `none`: None. No encryption: only for a relay on the same machine or a trusted network. [More](configuration.md#smtp). |

## `sendgrid`: SendGrid

| Key | Type | Default | What it is |
|---|---|---|---|
| `sendgrid` | section |  | **SendGrid**. Sends email through Twilio SendGrid's Mail Send API instead of SMTP. [More](configuration.md#sendgrid). |
| `sendgrid.api_key` | text |  | **SendGrid API key**. A SendGrid API key with the Mail Send permission. Setting it (or the key file) turns email on. [More](configuration.md#sendgrid). |
| `sendgrid.api_key_file` | text |  | **SendGrid API key file**. A file holding the SendGrid API key, instead of the key. Relative paths are from the config file's folder. Example: `secrets/sendgrid-key`. [More](configuration.md#sendgrid). |
| `sendgrid.from` | text |  | **Sender**. The address emails come from: a verified sender or an address on an authenticated domain. Required. Example: `Gatehouse <gatehouse@example.com>`. [More](configuration.md#sendgrid). |
| `sendgrid.region` | text | `global` | **SendGrid region**. `global` (api.sendgrid.com) or `eu` (api.eu.sendgrid.com, for an EU-pinned subuser). `global`: Global. api.sendgrid.com. `eu`: EU. api.eu.sendgrid.com, for accounts that keep their data in the EU. [More](configuration.md#sendgrid). |
| `sendgrid.timeout` | duration | `10s` | **API timeout**. How long one call to the SendGrid API may take. From `1s` to `1m`. Advanced. [More](configuration.md#sendgrid). |

## `twilio_email`: Twilio Email

| Key | Type | Default | What it is |
|---|---|---|---|
| `twilio_email` | section |  | **Twilio Email**. Sends email through the Twilio Email API instead of SMTP. [More](configuration.md#twilio-email). |
| `twilio_email.api_key_sid` | text |  | **Twilio API key SID**. An API key SID (SK...) or the account SID (AC...). Setting it turns email on. [More](configuration.md#twilio-email). |
| `twilio_email.api_key_sid_file` | text |  | **Twilio API key SID file**. A file holding the API key SID, instead of api_key_sid. Relative paths are from the config file's folder. Example: `secrets/twilio-sid`. [More](configuration.md#twilio-email). |
| `twilio_email.api_key_secret` | text |  | **Twilio API key secret**. The API key's secret, or the auth token with an account SID. [More](configuration.md#twilio-email). |
| `twilio_email.api_key_secret_file` | text |  | **Twilio API key secret file**. A file holding the API key secret, instead of the secret. Relative paths are from the config file's folder. Example: `secrets/twilio-secret`. [More](configuration.md#twilio-email). |
| `twilio_email.from` | text |  | **Sender**. The address emails come from, with a display name, on a domain verified in the Twilio Console. Plain ASCII only. Example: `Gatehouse <gatehouse@example.com>`. [More](configuration.md#twilio-email). |
| `twilio_email.timeout` | duration | `10s` | **API timeout**. How long one call to the Twilio Email API may take. From `1s` to `1m`. Advanced. [More](configuration.md#twilio-email). |

## `mtls`: Client certificates

| Key | Type | Default | What it is |
|---|---|---|---|
| `mtls` | section |  | **Client certificates**. How client TLS certificates reach Gatehouse from the proxy in front, for certificate client authentication. Server-wide. [More](configuration.md#mtls-client-certificates). |
| `mtls.client_cert_header` | text |  | **Client certificate header**. The header your TLS proxy puts the client's certificate in; setting it turns client certificates on. Read only from trusted_proxies, which must remove any copy the client sent. Example: `X-Client-Cert`. [More](configuration.md#mtls-client-certificates). |
| `mtls.ca_file` | text |  | **CA certificates file**. A PEM file of the CA certificates that tls_client_auth clients' certificates must chain to. Gatehouse checks the chain itself, so the proxy may accept any certificate. Needs client_cert_header. Example: `/etc/gatehouse/client-ca.pem`. |

## `redis`: Redis

| Key | Type | Default | What it is |
|---|---|---|---|
| `redis` | section |  | **Redis**. Shares rate limits, email allowances and security notices between instances. Optional; without it each instance counts on its own. Server-wide. [More](configuration.md#redis). |
| `redis.url` | text |  | **Redis URL**. `redis://host:port/db`, or `rediss://` for TLS. Setting it shares rate limits and email allowances between instances. Example: `rediss://redis.example.com:6380/0`. [More](configuration.md#redis). |
| `redis.password` | text |  | **Redis password**. The Redis password, unless the URL has one. Use `${NAME}` or the password file to keep it out of the config file. [More](configuration.md#redis). |
| `redis.password_file` | text |  | **Redis password file**. A file holding the Redis password, instead of the password. Relative paths are from the config file's folder. Example: `secrets/redis-password`. [More](configuration.md#redis). |
| `redis.key_prefix` | text | `gatehouse:` | **Key prefix**. Starts every key Gatehouse writes in Redis, so it can share a database. Advanced. [More](configuration.md#redis). |

## `par`: Pushed authorization requests

| Key | Type | Default | What it is |
|---|---|---|---|
| `par` | section |  | **Pushed authorization requests**. Settings for the PAR endpoint (RFC 9126). [More](configuration.md#par-pushed-authorization-requests). |
| `par.required` | true or false |  | **Require pushed requests**. Accepts authorization requests only through the pushed authorization request endpoint, for every app in the realm. [More](configuration.md#par-pushed-authorization-requests). |
| `par.request_uri_ttl` | duration | `1m` | **Request URI lifetime**. How long a pushed request's request_uri can be used. From `5s` to `10m`. Advanced. [More](configuration.md#par-pushed-authorization-requests). |

## `dpop`: DPoP

| Key | Type | Default | What it is |
|---|---|---|---|
| `dpop` | section |  | **DPoP**. Settings for proof-of-possession tokens (RFC 9449). [More](configuration.md#dpop-proof-of-possession). |
| `dpop.require_nonce` | true or false |  | **Require DPoP nonces**. Makes apps include a nonce Gatehouse handed out (the DPoP-Nonce header) in every DPoP proof, so proofs can't be made ahead of time. [More](configuration.md#dpop-proof-of-possession). |
| `dpop.nonce_ttl` | duration | `5m` | **Nonce lifetime**. How long a DPoP nonce is accepted. From `10s` to `1h`. Advanced. [More](configuration.md#dpop-proof-of-possession). |
| `dpop.proof_max_age` | duration | `5m` | **Proof age limit**. How old a DPoP proof's iat may be. From `10s` to `1h`. Advanced. [More](configuration.md#dpop-proof-of-possession). |

## `passwords`: Password policy

| Key | Type | Default | What it is |
|---|---|---|---|
| `passwords` | section |  | **Password policy**. How long passwords must be, which are refused, and what happens when one is guessed wrong. [More](configuration.md#passwords). |
| `passwords.min_length` | whole number | `10` | **Minimum length**. The fewest characters a new password may have. Left out, it is local.password_min_length. At least `8`. Unit: characters. [More](configuration.md#passwords). |
| `passwords.max_length` | whole number | `512` | **Maximum length**. The most characters a new password may have. Keep it generous, so passphrases and password managers work. From `64` to `4096`. Unit: characters. Advanced. |
| `passwords.require_classes` | whole number | `0` | **Required character classes**. How many of lowercase, uppercase, digits and other characters a password must mix. 0 asks for none, as NIST advises. From `0` to `4`. Unit: character classes. |
| `passwords.common_list` | true or false | `true` | **Refuse common passwords**. Refuses passwords on the bundled list of the most common ones, also with digits and symbols around them. |
| `passwords.context_words` | true or false | `true` | **Refuse context words**. Refuses passwords that are little more than the account's email address or name, the realm or the issuer's host name. |
| `passwords.deny_words` | list of text |  | **Denied words**. More words a password may not be built from, such as the organization's name or its products. Compared like the account's email and name. |
| `passwords.breach_check` | section |  | **Breach check**. Refuses passwords known from data breaches, by asking Have I Been Pwned. [More](configuration.md#passwords). |
| `passwords.breach_check.enabled` | true or false |  | **Check breaches**. Asks the Have I Been Pwned range API whether a new password appears in known breaches. Only the first five hex digits of its SHA-1 leave the server. |
| `passwords.breach_check.min_count` | whole number | `1` | **Minimum breach count**. How many breaches a password must have appeared in to be refused. At least `1`. Unit: breaches. Advanced. |
| `passwords.breach_check.fail_open` | true or false | `true` | **Accept when unreachable**. Accepts the password when the breach API can't be reached in time, so an outage doesn't stop sign-ups and resets. Set false to refuse it instead. Advanced. |
| `passwords.breach_check.timeout` | duration | `3s` | **Breach check timeout**. How long to wait for the breach API. At most `30s`. Advanced. |
| `passwords.wrong_password` | section |  | **Wrong password notices**. What a wrong password for an account does besides failing. [More](configuration.md#wrong-passwords). |
| `passwords.wrong_password.notify_user` | true or false |  | **Email the owner**. Emails the account's owner when a wrong password is entered for it, with the network it came from. Off by default: the owner's own typos count too. |
| `passwords.wrong_password.notify_every` | duration | `1h` | **Notice interval**. The least time between two wrong-password notices to one account, so whoever is guessing can't fill the owner's inbox. From `5m` to `24h`. Advanced. |
| `passwords.wrong_password.notify_sms` | true or false |  | **Text the owner**. Also texts the account's verified phone number, as often as the email goes. Needs sms.provider twilio or webhook. Needs `sms` set up. [More](configuration.md#text-message-notices). |

## `lockout`: Account lockout

| Key | Type | Default | What it is |
|---|---|---|---|
| `lockout` | section |  | **Account lockout**. Locks password and code sign-in to an account after repeated wrong guesses from anywhere. Off unless a limit is set. [More](configuration.md#account-lockout). |
| `lockout.max_failures` | whole number | `0` | **Failures before a lock**. How many wrong passwords and second-factor codes, together, within the window lock the account. 0 turns the lockout off; otherwise at least 3. At least `0`. Unit: failures. [More](configuration.md#account-lockout). |
| `lockout.window` | duration | `15m` | **Failure window**. How long failures are counted for, from the first. From `1m` to `24h`. |
| `lockout.duration` | duration | `15m` | **Lock duration**. How long the account stays locked. At most 24 hours: locks are always temporary. From `1m` to `24h`. |
| `lockout.notify_user` | true or false | `true` | **Email the owner**. Emails the account's owner when it is locked. |
| `lockout.notify_sms` | true or false |  | **Text the owner**. Also texts the account's verified phone number when it is locked. Needs sms.provider twilio or webhook. Needs `sms` set up. [More](configuration.md#text-message-notices). |

## `captcha`: Captcha

| Key | Type | Default | What it is |
|---|---|---|---|
| `captcha` | section |  | **Captcha**. Asks people to pass a captcha before sign-up, sign-in and similar requests. Off unless a provider is set. [More](configuration.md#captcha). |
| `captcha.provider` | text |  | **Captcha provider**. `turnstile` (Cloudflare), `recaptcha_v2` or `recaptcha_v3` (Google). Empty turns captchas off. `turnstile`: Cloudflare Turnstile. Usually no challenge at all. `recaptcha_v2`: Google reCAPTCHA v2. The checkbox, or invisible. `recaptcha_v3`: Google reCAPTCHA v3. A score, with no challenge: requests below the minimum score are refused. [More](configuration.md#captcha). |
| `captcha.site_key` | text |  | **Site key**. The provider's public key, which the browser renders the widget with. |
| `captcha.secret_key` | text |  | **Secret key**. The provider's secret key, which Gatehouse verifies answers with. It is never sent to the browser. Set it or secret_file. |
| `captcha.secret_file` | text |  | **Secret key file**. A file holding the provider's secret key, instead of secret_key. Example: `/run/secrets/captcha`. |
| `captcha.on` | list of text |  | **Guarded flows**. The flows that ask for a captcha: signup, password_login, password_forgot, device_code and email_code. Empty means all of them. |
| `captcha.mode` | text | `always` | **Captcha mode**. `always` asks on every request of a guarded flow; `after_failures` only once a network or an email address has had too many failures. `always`: Always. Every request in the guarded flows needs the captcha. `after_failures`: After failures. Only once a network or an email address has failed several times. |
| `captcha.failures` | whole number | `3` | **Failures before a captcha**. With after_failures, how many failures within the failure window bring up the captcha. At least `1`. Unit: failures. |
| `captcha.failure_window` | duration | `1h` | **Failure window**. With after_failures, how long failures are counted for. From `1m` to `24h`. |
| `captcha.min_score` | number | `0.5` | **Minimum score**. The lowest reCAPTCHA v3 score accepted, from 0.0 (a bot) to 1.0 (a person). Only for recaptcha_v3. From `0` to `1`. |
| `captcha.invisible` | true or false |  | **Invisible widget**. Shows reCAPTCHA v2 as the invisible widget instead of the checkbox. Only for recaptcha_v2. |
| `captcha.recaptcha_net` | true or false |  | **Use recaptcha.net**. Loads and verifies reCAPTCHA through www.recaptcha.net instead of www.google.com, for networks where google.com is blocked. Advanced. |
| `captcha.hostnames` | list of text |  | **Allowed hostnames**. The hosts the provider must report the captcha was solved on. Empty means the issuer's host. Advanced. |
| `captcha.timeout` | duration | `5s` | **Verification timeout**. How long the call that verifies an answer may take. At most `30s`. Advanced. |

## `sms`: Text messages

| Key | Type | Default | What it is |
|---|---|---|---|
| `sms` | section |  | **Text messages**. Sends codes and notices by SMS. Off unless a provider is set. [More](configuration.md#sms). |
| `sms.provider` | text |  | **SMS provider**. `twilio_verify` (Twilio makes, sends and checks the code), `twilio` (Gatehouse's code, sent by Twilio) or `webhook` (a signed POST to your own service). Empty turns text messages off. `twilio_verify`: Twilio Verify. Twilio makes, sends and checks the code. `twilio`: Twilio Messaging. Gatehouse makes and checks the code; Twilio delivers it. `webhook`: Webhook. A signed POST to your own service, which sends the message. [More](configuration.md#sms). |
| `sms.second_factor` | true or false | `true` | **SMS as a second factor**. Offers a verified phone number as a second sign-in step. Set false to only verify the numbers people add on the account page. |
| `sms.allowed_prefixes` | list of text |  | **Allowed prefixes**. The E.164 prefixes phone numbers may start with: country calling codes such as +1 and +44, or longer ones such as +1415. Required: there is no "everywhere". [More](security.md#text-messages). |
| `sms.blocked_prefixes` | list of text |  | **Blocked prefixes**. Prefixes refused even under an allowed one, such as premium-rate ranges. |
| `sms.code_ttl` | duration | `5m` | **Code lifetime**. How long a texted code works. From `1m` to `15m`. |
| `sms.code_length` | whole number | `6` | **Code length**. How many digits a texted code has. Twilio Verify picks its own. From `6` to `8`. Unit: digits. |
| `sms.limits` | section |  | **Message limits**. Caps on how many text messages are sent, against cost and toll fraud. With Redis they are shared by every instance. |
| `sms.limits.per_number_per_hour` | whole number | `3` | **Per number per hour**. The most messages one phone number is sent in an hour. At least `1`. Unit: messages. |
| `sms.limits.per_number_per_day` | whole number | `10` | **Per number per day**. The most messages one phone number is sent in a day. At least `1`. Unit: messages. |
| `sms.limits.per_account_per_day` | whole number | `10` | **Per account per day**. The most messages sent for one account in a day. At least `1`. Unit: messages. |
| `sms.limits.per_network_per_hour` | whole number | `10` | **Per network per hour**. The most messages sent in an hour at the request of one client network (an IPv4 address, or an IPv6 /64). At least `1`. Unit: messages. |
| `sms.limits.daily_cap` | whole number | `500` | **Daily cap**. The most messages the realm sends in a day, whoever they are for: the ceiling on what a fraud run can cost. At least `1`. Unit: messages. |
| `sms.twilio` | section |  | **Twilio account**. The Twilio account for the twilio and twilio_verify providers. |
| `sms.twilio.account_sid` | text |  | **Account SID**. The Twilio account's SID, which starts with AC. |
| `sms.twilio.api_key_sid` | text |  | **API key SID**. A Twilio API key (SK...) to sign in with instead of the auth token. Recommended: a restricted key can only send messages, and revoking it leaves the account and every other app untouched. Set it with api_key_secret, or set auth_token. |
| `sms.twilio.api_key_sid_file` | text |  | **API key SID file**. A file holding the API key SID, instead of api_key_sid. Example: `/run/secrets/twilio-sms-sid`. |
| `sms.twilio.api_key_secret` | text |  | **API key secret**. The API key's secret. Set it or api_key_secret_file. |
| `sms.twilio.api_key_secret_file` | text |  | **API key secret file**. A file holding the API key secret, instead of api_key_secret. Example: `/run/secrets/twilio-sms-secret`. |
| `sms.twilio.auth_token` | text |  | **Auth token**. The Twilio account's auth token, which can do anything on the account. Prefer api_key_sid and api_key_secret. Set it or auth_token_file. |
| `sms.twilio.auth_token_file` | text |  | **Auth token file**. A file holding the Twilio auth token, instead of auth_token. Example: `/run/secrets/twilio`. |
| `sms.twilio.verify_service_sid` | text |  | **Verify service SID**. The Twilio Verify service that sends and checks the codes, which starts with VA. Required for twilio_verify. |
| `sms.twilio.from` | text |  | **Sender number**. The E.164 number messages are sent from, for twilio. Set it or messaging_service_sid. Example: `+14155550100`. |
| `sms.twilio.messaging_service_sid` | text |  | **Messaging service SID**. The Twilio Messaging Service that sends the messages, for twilio, instead of from. |
| `sms.webhook` | section |  | **SMS webhook**. Your own service that sends the messages, for the webhook provider. |
| `sms.webhook.url` | text |  | **Webhook URL**. Where each message is posted as signed JSON. Must be https (http only to localhost). Example: `https://sms.example.com/send`. |
| `sms.webhook.secret` | text |  | **Webhook secret**. The key each request is signed with (HMAC-SHA256), at least 32 characters. Set it or secret_file. |
| `sms.webhook.secret_file` | text |  | **Webhook secret file**. A file holding the webhook secret, instead of secret. Example: `/run/secrets/sms-webhook`. |
| `sms.timeout` | duration | `10s` | **Provider timeout**. How long one call to the provider may take. Advanced. |

## `mfa`: Second-factor policy

| Key | Type | Default | What it is |
|---|---|---|---|
| `mfa` | section |  | **Second-factor policy**. Who must use a second factor, and which kinds are offered. [More](configuration.md#mfa-policy-and-terms). |
| `mfa.required_for` | section |  | **Second factor required for**. An access rule naming the users who must have a second factor; one without is asked to set one up after signing in. Empty means nobody. [More](configuration.md#mfa-policy-and-terms). |
| `mfa.required_for.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `mfa.required_for.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `mfa.required_for.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `mfa.required_for.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `mfa.required_for.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |

## `acr`: ACR levels

| Key | Type | Default | What it is |
|---|---|---|---|
| `acr` | section |  | **ACR levels**. Named assurance levels sign-ins reach, which apps and APIs can ask for or require. [More](configuration.md#acr-levels-and-step-up). |
| `acr.levels` | list of sections |  | **ACR levels**. The levels of assurance, weakest first; tokens carry the strongest one the sign-in reached as acr. Empty turns ACR levels and step-up off. [More](configuration.md#acr-levels-and-step-up). |
| `acr.levels[].value` | text |  | **ACR value**. The value tokens carry and apps ask for, such as a URN or a number. Printable ASCII without spaces, up to 128 characters, each listed once. Example: `urn:example:acr:mfa`. |
| `acr.levels[].amr` | list of text |  | **Required methods**. The methods the sign-in must have used to reach the level: pwd, otp, hwk, user, mfa, sms, email or fed (RFC 8176). Empty means every sign-in reaches it. |

## `terms`: Terms of service

| Key | Type | Default | What it is |
|---|---|---|---|
| `terms` | section |  | **Terms of service**. Terms everyone accepts once at sign-in, and again for each new version. [More](configuration.md#mfa-policy-and-terms). |
| `terms.version` | text |  | **Terms version**. The name of the current terms; changing it asks everyone to accept again. Letters, digits and . _ - (up to 64). Needed when any terms setting is set. Example: `2026-01`. [More](configuration.md#mfa-policy-and-terms). |
| `terms.url` | text |  | **Terms URL**. Where the terms are published; the acceptance page links to it. An http(s) URL, needed when any terms setting is set. Example: `https://example.com/terms`. |
| `terms.required` | true or false |  | **Require acceptance**. Asks everyone to accept the current version once, at their next sign-in, before returning to the app. |

## `i18n`: Languages

| Key | Type | Default | What it is |
|---|---|---|---|
| `i18n` | section |  | **Languages**. The languages pages and emails are offered in, and the default one. [More](configuration.md#localization). |
| `i18n.default_locale` | text | `en` | **Default language**. The language used when nothing else picks one. Must be one of the offered languages. [More](configuration.md#localization). |
| `i18n.locales` | list of text |  | **Languages**. The languages offered, as BCP 47 tags of shipped catalogs: en, de, es, fr, pt-BR, ja, zh-Hans, ar. Empty means every shipped language. [More](localization.md#configuration). |
| `i18n.picker` | true or false | `true` | **Language picker**. Shows a language picker on the sign-in pages when more than one language is offered. |

## `webhooks`: Webhooks

| Key | Type | Default | What it is |
|---|---|---|---|
| `webhooks` | list of sections |  | **Webhooks**. HTTP endpoints the realm's audited events are sent to, signed. [More](configuration.md#webhooks). |
| `webhooks[].id` | text |  | **Webhook ID**. Names the webhook in the admin API, the CLI and the delivery log: 1 to 63 lowercase letters, digits, - and _. Unique in the realm. Example: `crm`. [More](configuration.md#webhooks). |
| `webhooks[].url` | text |  | **Endpoint URL**. Where the events are posted. Must be https (http only to localhost), without credentials or a fragment; redirects aren't followed. Example: `https://hooks.example.com/gatehouse`. |
| `webhooks[].secret` | text |  | **Signing secret**. The secret deliveries are signed with: "whsec_" and the base64 of 24 to 64 random bytes, as `gatehouse webhooks secret` makes. Set it or secret_file. |
| `webhooks[].secret_file` | text |  | **Signing secret file**. A file holding the signing secret, instead of secret. Example: `secrets/webhook-crm`. |
| `webhooks[].previous_secret` | text |  | **Previous signing secret**. The secret being replaced, while receivers move to the new one. Each delivery then carries a signature with both. Advanced. |
| `webhooks[].previous_secret_file` | text |  | **Previous signing secret file**. A file holding the previous signing secret, instead of previous_secret. Advanced. |
| `webhooks[].events` | list of text |  | **Events**. The event types to send, or "*" for all of them. Required. [More](observability.md#event-types). |
| `webhooks[].include_pii` | true or false |  | **Include personal data**. Adds the client's IP address and the user's email address, name and account state to each event. Without it, an event names the user only by their Gatehouse ID. |
| `webhooks[].timeout` | duration | `10s` | **Attempt timeout**. How long one delivery attempt may take. From `1s` to `30s`. Advanced. |
| `webhooks[].retry_for` | duration | `24h` | **Retry for**. How long a failing delivery is retried, with exponential backoff, before it is given up. From `1m` to `168h`. Advanced. |

## `metrics`: Prometheus metrics

A change waits for a restart.

| Key | Type | Default | What it is |
|---|---|---|---|
| `metrics` | section |  | **Prometheus metrics**. Serves metrics and health checks on a listener of their own. Off unless its address is set. Server-wide. [More](configuration.md#metrics). |
| `metrics.listen` | text |  | **Metrics listener**. The host:port Prometheus metrics, /healthz and /readyz are served on, apart from the public port. Empty turns it off. Keep it private: it has no authentication. Example: `127.0.0.1:9090`. [More](configuration.md#metrics). |

## `telemetry`: OpenTelemetry

A change waits for a restart.

| Key | Type | Default | What it is |
|---|---|---|---|
| `telemetry` | section |  | **OpenTelemetry**. Exports metrics and traces to an OTLP collector. Off unless an endpoint is set. Server-wide. [More](configuration.md#telemetry). |
| `telemetry.service_name` | text | `gatehouse` | **Service name**. The service.name resource attribute sent with everything exported. Advanced. |
| `telemetry.resource_attributes` | mapping of names to text |  | **Resource attributes**. More resource attributes sent with everything exported, such as deployment.environment.name. Names are lowercase, with dots and underscores. Advanced. |
| `telemetry.otlp` | section |  | **OTLP collector**. The OpenTelemetry collector metrics and traces are exported to. Nothing is exported until its endpoint is set. [More](configuration.md#telemetry). |
| `telemetry.otlp.endpoint` | text |  | **Collector endpoint**. The collector's base URL for http/protobuf (/v1/metrics and /v1/traces are added), or host:port for grpc. Setting it turns export on. Example: `https://otel.example.com:4318`. |
| `telemetry.otlp.protocol` | text | `http/protobuf` | **OTLP protocol**. `http/protobuf` or `grpc`. `http/protobuf`: HTTP (protobuf). OTLP over HTTP, usually port 4318. `grpc`: gRPC. OTLP over gRPC, usually port 4317. Advanced. |
| `telemetry.otlp.headers` | mapping of names to text |  | **Export headers**. Headers sent with every export, usually the collector's token. |
| `telemetry.otlp.headers_file` | text |  | **Headers file**. A file of more export headers, one "Name: value" per line, to keep tokens out of the config file. Lines starting with # are comments. Example: `secrets/otlp-headers`. |
| `telemetry.otlp.insecure` | true or false |  | **Export without TLS**. Sends without TLS, to an http:// endpoint or plaintext gRPC. Only for a collector on localhost; an http:// endpoint needs it. |
| `telemetry.otlp.timeout` | duration | `10s` | **Export timeout**. How long one export may take. From `1s` to `1m`. Advanced. |
| `telemetry.metrics` | section |  | **Metrics export**. Pushing the server's metrics to the collector. |
| `telemetry.metrics.enabled` | true or false | `true` | **Push metrics**. Pushes the server's metrics to the collector when otlp.endpoint is set. Set false to send traces only. |
| `telemetry.metrics.export_interval` | duration | `1m` | **Export interval**. How often metrics are pushed. At least `5s`. Advanced. |
| `telemetry.traces` | section |  | **Tracing**. Recording traces and exporting them to the collector. [More](observability.md#tracing). |
| `telemetry.traces.enabled` | true or false |  | **Record traces**. Records spans and exports them to the collector. Needs otlp.endpoint. |
| `telemetry.traces.sample_ratio` | number | `0.1` | **Sample ratio**. The share of traces kept, from 0 (none) to 1 (all). Requests that arrive with a traceparent header from outside are sampled by it too. From `0` to `1`. |
| `telemetry.traces.db_statements` | true or false |  | **Record SQL statements**. Adds each database query's SQL text, without its values, to its span. Advanced. |

## `ldap`: LDAP directories

| Key | Type | Default | What it is |
|---|---|---|---|
| `ldap` | list of sections |  | **LDAP directories**. LDAP or Active Directory servers people sign in to with the password form. [More](directory.md#ldap-and-active-directory). |
| `ldap[].id` | text |  | **Directory ID**. Names the directory in metrics, sessions and linked identities: lowercase letters, digits, - and _. Unique among directories and upstreams; local, passkey, email and scim are reserved. Example: `corp`. [More](directory.md#ldap-and-active-directory). |
| `ldap[].name` | text |  | **Name**. The directory's name as people see it, such as on the account page. Empty means the ID. Example: `Corp directory`. |
| `ldap[].preset` | text |  | **Preset**. Fills in the user filter, username attributes, ID, email, name and group attributes of a kind of directory: active_directory, openldap or freeipa (389 Directory Server). Anything set alongside wins. Example: `active_directory`. [More](directory.md#ldap-and-active-directory). |
| `ldap[].url` | text |  | **Server URL**. The directory server: ldaps://host[:port] (TLS from the start, port 636) or ldap://host[:port] (port 389, upgraded with StartTLS). Example: `ldaps://dc1.corp.example.com`. |
| `ldap[].insecure` | true or false |  | **Insecure connection**. Allows plain ldap:// without StartTLS, only to a loopback address (a directory on the same host, or tests). Advanced. |
| `ldap[].ca_file` | text |  | **CA file**. The certificate authorities (PEM) that verify the server's certificate. Empty means the system's roots. Example: `/etc/gatehouse/corp-ca.pem`. |
| `ldap[].server_name` | text |  | **TLS server name**. The name the server's certificate must have, when the URL's host is an address or another name. Empty means the URL's host. Example: `dc1.corp.example.com`. Advanced. |
| `ldap[].bind_dn` | text |  | **Bind DN**. The DN of the service account users are looked up with, which needs to read user and group entries. Empty means an anonymous search. Example: `CN=gatehouse,OU=Service Accounts,DC=corp,DC=example,DC=com`. |
| `ldap[].bind_password` | text |  | **Bind password**. The service account's password. Set it or a bind password file, not both; needs the bind DN. |
| `ldap[].bind_password_file` | text |  | **Bind password file**. A file holding the service account's password. Set it or the bind password, not both. Example: `/etc/gatehouse/secrets/ldap-bind`. |
| `ldap[].users` | section |  | **User search**. Where user entries are and how a typed username finds one. [More](directory.md#signing-in). |
| `ldap[].users.base_dn` | text |  | **Base DN**. The DN under which user entries are searched. Required. Example: `OU=People,DC=corp,DC=example,DC=com`. |
| `ldap[].users.scope` | text | `sub` | **Search scope**. How deep the search goes: sub (the base DN and everything under it) or one (only its direct children). Advanced. |
| `ldap[].users.filter` | text |  | **User filter**. An LDAP filter selecting the entries that are users, ANDed with the typed username's match. Empty means the preset's, or else (objectClass=person). Example: `(objectClass=inetOrgPerson)`. |
| `ldap[].users.username_attributes` | list of text |  | **Username attributes**. The attributes a typed username is matched against (any of them may match), such as uid, sAMAccountName or userPrincipalName. Empty means the preset's, or else uid. |
| `ldap[].attributes` | section |  | **Attributes**. Which entry attributes give the user's stable ID, email, name and custom attributes. |
| `ldap[].attributes.id` | text |  | **ID attribute**. The entry's stable, never reassigned identifier, which links it to the Gatehouse account: entryUUID, objectGUID, ipaUniqueID or nsUniqueId. Required unless a preset sets it; never the DN or the email. Example: `entryUUID`. |
| `ldap[].attributes.email` | text | `mail` | **Email attribute**. The attribute holding the user's email address. |
| `ldap[].attributes.name` | text |  | **Name attribute**. The attribute holding the user's display name. Empty means the preset's, or else cn. Example: `displayName`. |
| `ldap[].attributes.custom` | mapping of names to text |  | **Custom attributes**. Sets Gatehouse custom attributes (attributes:) from entry attributes, as Gatehouse attribute name to LDAP attribute. A string_list gets every value, other types the first. Needs `attributes` set up. [More](configuration.md#custom-user-attributes). |
| `ldap[].groups` | section |  | **Groups**. How a user's directory groups are found and which Gatehouse groups they map to. |
| `ldap[].groups.member_of` | text |  | **Member-of attribute**. The user attribute that lists the DNs of their groups (memberOf on Active Directory, FreeIPA and OpenLDAP with the memberof overlay). Set this or a group search base DN, not both. Example: `memberOf`. |
| `ldap[].groups.base_dn` | text |  | **Group search base DN**. Finds groups with a search under this DN instead of a member-of attribute. Empty means no group search. Example: `OU=Groups,DC=corp,DC=example,DC=com`. |
| `ldap[].groups.filter` | text | `(\|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=group))` | **Group filter**. An LDAP filter selecting the entries that are groups in the group search. Only with a group search base DN. Advanced. |
| `ldap[].groups.member_attribute` | text | `member` | **Member attribute**. The group attribute that lists its members, such as member or uniqueMember. Only with a group search base DN. Advanced. |
| `ldap[].groups.member_uid` | text |  | **Member UID attribute**. A user attribute whose value the member attribute holds instead of the user's DN (uid, for memberUid groups). Only with a group search; empty means the DN. Example: `uid`. Advanced. |
| `ldap[].groups.map` | mapping of names to text |  | **Group map**. Directory group DN to Gatehouse group name. DNs are compared case-insensitively; the groups are database groups, created when missing, never configured groups. [More](configuration.md#groups). |
| `ldap[].trust_email` | true or false |  | **Trust emails**. Counts the mail attribute as a verified address. Only for a directory whose addresses its administrators set: users who can write their own mail attribute could claim any address. |
| `ldap[].pool_size` | whole number | `4` | **Connection pool size**. How many service-account connections are kept open for searches. From `1` to `64`. Unit: connections. Advanced. |
| `ldap[].timeout` | duration | `5s` | **Timeout**. How long connecting, and each operation on the directory, may take. From `1s` to `1m`. Advanced. |
| `ldap[].sync` | section |  | **Sync**. The periodic sync that updates and disables accounts from the directory. [More](directory.md#sync). |
| `ldap[].sync.interval` | duration |  | **Sync interval**. How often the whole directory is searched to update and disable accounts; one instance runs each sync. Empty or 0 turns the sync off. At least `5m`. [More](directory.md#sync). |
| `ldap[].sync.disable_missing` | true or false | `true` | **Disable missing users**. Disables Gatehouse accounts whose entry is gone or no longer matches the user filter. Accounts disabled in the directory are always disabled. |
| `ldap[].sync.page_size` | whole number | `500` | **Sync page size**. How many entries each page of the sync's search returns. From `1` to `5000`. Unit: entries. Advanced. |

## `scim`: SCIM provisioning

| Key | Type | Default | What it is |
|---|---|---|---|
| `scim` | section |  | **SCIM provisioning**. The SCIM 2.0 service at `/scim/v2`, where an identity provider creates and updates users and groups. [More](directory.md#scim-20-provisioning). |
| `scim.clients` | list of sections |  | **Provisioning clients**. Each identity provider that provisions users, with its bearer token. Empty turns the SCIM service off. [More](directory.md#scim-20-provisioning). |
| `scim.clients[].id` | text |  | **Client ID**. Names the provisioning client in audit events and metrics: lowercase letters, digits, - and _. Example: `entra`. |
| `scim.clients[].token_hash` | text |  | **Token hash**. The hash of the client's bearer token (sha256:<hex>, from `gatehouse secret`). Set this or a token file, not both. |
| `scim.clients[].token_file` | text |  | **Token file**. A file holding the client's bearer token itself. Set this or a token hash, not both. Example: `/etc/gatehouse/secrets/scim-entra`. |
| `scim.delete` | text | `disable` | **On delete**. What DELETE /Users/{id} does: disable (the account stays, disabled, and can come back) or delete (the account is deleted). |
| `scim.trust_email` | true or false |  | **Trust emails**. Counts the email addresses the provider sends as verified. Only for a provider that sends addresses it has checked. |
| `scim.link_upstream` | text |  | **Linked upstream**. An upstream, by ID, whose sign-ins land on the provisioned accounts: a user's externalId is their subject there. Empty means provisioned users sign in some other way. Needs `upstreams` set up. Example: `entra-oidc`. [More](directory.md#how-provisioned-users-sign-in). |
| `scim.attributes` | mapping of names to text |  | **Attribute map**. Sets Gatehouse custom attributes from SCIM attributes, as Gatehouse attribute name to SCIM attribute (title, or an enterprise extension attribute written with its URN). Needs `attributes` set up. [More](configuration.md#custom-user-attributes). |
| `scim.max_results` | whole number | `200` | **Page size limit**. The most resources one page of a SCIM list returns. From `1` to `1000`. Unit: resources. Advanced. |
| `scim.local_passwords` | true or false |  | **Local passwords**. Lets provisioned accounts have a Gatehouse password and sign in with it. Off, the provider decides how they sign in, and a local password can't get around its policy. [More](directory.md#how-provisioned-users-sign-in). |

## `saml`: SAML identity provider

| Key | Type | Default | What it is |
|---|---|---|---|
| `saml` | section |  | **SAML identity provider**. Gatehouse as a SAML 2.0 identity provider, for the SAML service providers. [More](saml.md#gatehouse-as-an-identity-provider). |
| `saml.idp` | section |  | **SAML identity provider**. Gatehouse as a SAML 2.0 identity provider, which the applications under saml_service_providers sign people in with. [More](saml.md#gatehouse-as-an-identity-provider). |
| `saml.idp.enabled` | true or false |  | **Enabled**. Turns on the SAML identity provider, its metadata and its sign-in and logout endpoints under <issuer>/saml. Service providers can only be listed when it is on. [More](saml.md#gatehouse-as-an-identity-provider). |
| `saml.idp.entity_id` | text |  | **Entity ID**. The URI that names Gatehouse to service providers, at most 1024 characters. Empty means <issuer>/saml/metadata, where the metadata is published. Example: `https://auth.example.com/saml/metadata`. Advanced. |
| `saml.idp.key_type` | text | `rsa` | **Signing key type**. The kind of signing key generated when no key file is set: rsa (RSA-3072 with RSA-SHA256, which every service provider accepts) or ecdsa (P-256 with ECDSA-SHA256). Advanced. |
| `saml.idp.key_file` | text |  | **Signing key file**. A signing key of your own (PKCS#8 or PKCS#1 PEM), set together with its certificate file. Empty means saml-idp.key in signing.keys_dir, generated with a self-signed certificate on first start. Example: `/etc/gatehouse/saml-idp.key`. Advanced. |
| `saml.idp.certificate_file` | text |  | **Signing certificate file**. The X.509 certificate (PEM) of the signing key file, set together with it. Empty means saml-idp.crt in signing.keys_dir, generated on first start. Example: `/etc/gatehouse/saml-idp.crt`. Advanced. |
| `saml.idp.previous_certificates` | list of text |  | **Previous certificates**. Retired signing certificates (PEM files) still published in the metadata after a key rotation, so service providers that refresh it trust the new key before the old one goes. Advanced. |
| `saml.idp.assertion_ttl` | duration | `5m` | **Assertion lifetime**. How long a signed assertion may be presented to a service provider. Keep it short, especially with IdP-initiated sign-in. From `30s` to `10m`. Advanced. |

## `saml_service_providers`: SAML service providers

| Key | Type | Default | What it is |
|---|---|---|---|
| `saml_service_providers` | list of sections |  | **SAML service providers**. The applications that sign people in with Gatehouse over SAML 2.0. [More](saml.md#gatehouse-as-an-identity-provider). |
| `saml_service_providers[].entity_id` | text |  | **Entity ID**. The service provider's entity ID, an absolute URI of at most 1024 characters, as its metadata or its own settings give it. Each service provider needs a different one. Example: `https://wiki.example.com/saml/metadata`. |
| `saml_service_providers[].name` | text |  | **Name**. The application's name, shown on the sign-in page. Empty means the entity ID. Example: `Wiki`. |
| `saml_service_providers[].acs_urls` | list of text |  | **ACS URLs**. The assertion consumer service URLs responses may be posted to, compared exactly. With metadata, only its endpoints also listed here are used; empty means every HTTP-POST endpoint of the metadata. |
| `saml_service_providers[].slo_url` | text |  | **Single logout URL**. The service provider's single logout endpoint (HTTP-Redirect binding). Only for a service provider without metadata: metadata lists its own endpoints. Example: `https://wiki.example.com/saml/slo`. [More](saml.md#single-logout). |
| `saml_service_providers[].metadata_url` | text |  | **Metadata URL**. An https URL of the service provider's SAML metadata (its endpoints and certificates), fetched without reaching private addresses and refreshed regularly. Set this or a metadata file, not both. Example: `https://wiki.example.com/saml/metadata`. |
| `saml_service_providers[].metadata_file` | text |  | **Metadata file**. A file with the service provider's SAML metadata (its endpoints and certificates). Set this or a metadata URL, not both. Example: `/etc/gatehouse/wiki-metadata.xml`. |
| `saml_service_providers[].metadata_signing_certificate_file` | text |  | **Metadata signing certificate file**. A certificate (PEM) the metadata must carry a valid signature from. Only with a metadata URL or file; empty means the metadata needn't be signed. Example: `/etc/gatehouse/wiki-metadata.crt`. Advanced. |
| `saml_service_providers[].metadata_refresh` | duration | `24h` | **Metadata refresh interval**. How often metadata from a metadata URL is fetched again. Only with a metadata URL. At least `5m`. Advanced. |
| `saml_service_providers[].certificate_file` | text |  | **Certificate file**. The service provider's certificate (PEM) when it publishes no metadata. It verifies signed requests and, with encrypted assertions, is encrypted to. Example: `/etc/gatehouse/wiki.crt`. |
| `saml_service_providers[].name_id_format` | text | `persistent` | **NameID format**. The subject's NameID: persistent (an opaque ID for the user that differs at each service provider) or email (the user's verified address, which can change: only for service providers that need it). |
| `saml_service_providers[].attributes` | list of sections |  | **Attributes**. The attributes the assertions carry, each with the name the service provider expects and where its values come from. Empty means mail and displayName. [More](saml.md#gatehouse-as-an-identity-provider). |
| `saml_service_providers[].attributes[].name` | text |  | **Name**. The attribute's name as the service provider expects it, such as a URN or displayName. Each name may be listed once. Example: `urn:oid:0.9.2342.19200300.100.1.3`. |
| `saml_service_providers[].attributes[].friendly_name` | text |  | **Friendly name**. A readable name sent alongside the attribute's name, such as mail. Empty sends none. Example: `mail`. |
| `saml_service_providers[].attributes[].name_format` | text |  | **Name format**. How the service provider reads the name: uri, basic or unspecified (or the full urn:oasis:names:tc:SAML:2.0:attrname-format URN). Empty means unspecified. Advanced. |
| `saml_service_providers[].attributes[].user` | text |  | **User field**. Takes the value from the user: id, email (only when verified), name or username (the email's local part). Set one value source per attribute. Example: `email`. |
| `saml_service_providers[].attributes[].roles` | text |  | **Roles**. Set to realm to send the user's realm roles. Set one value source per attribute. Example: `realm`. |
| `saml_service_providers[].attributes[].org` | text |  | **Organization field**. Takes the value from the organization the sign-in is for: id, slug, name or roles. Set one value source per attribute. Needs `organizations` set up. Example: `slug`. [More](organizations.md). |
| `saml_service_providers[].attributes[].attribute` | text |  | **User attribute**. Takes the value from a custom user attribute, by its name under attributes. Set one value source per attribute. Needs `attributes` set up. Example: `department`. [More](configuration.md#custom-user-attributes). |
| `saml_service_providers[].attributes[].groups` | text |  | **Groups**. Sends the user's groups: names or paths. Set one value source per attribute. Example: `paths`. [More](configuration.md#claim-mappers). |
| `saml_service_providers[].attributes[].upstream_claim` | text |  | **Upstream claim**. Takes the value from a claim the user's upstream gave at their last sign-in through it. Set one value source per attribute. Needs `upstreams` set up. [More](configuration.md#claim-mappers). |
| `saml_service_providers[].attributes[].upstream` | text |  | **Upstream**. Limits the upstream claim to the sign-ins through this upstream, by its ID. Only with an upstream claim; empty means any upstream. Needs `upstreams` set up. |
| `saml_service_providers[].attributes[].value` | any YAML |  | **Value**. A constant value: a string, number, boolean or list of strings. Set one value source per attribute. |
| `saml_service_providers[].access` | section |  | **Access**. Who may sign in to the service provider: emails, subjects, domains, groups or any user, as for clients. Required. [More](configuration.md#roles-and-access-rules). |
| `saml_service_providers[].access.emails` | list of text |  | **Email addresses**. Users whose email address is one of these match, once the address is verified. Case doesn't matter. [More](configuration.md#roles-and-access-rules). |
| `saml_service_providers[].access.subjects` | list of text |  | **User IDs**. Gatehouse user IDs, or `<upstream id>:<sub>` for a provider sign-in the user has linked (`google:1098...`). A bare provider subject is refused. [More](configuration.md#roles-and-access-rules). |
| `saml_service_providers[].access.domains` | list of text |  | **Email domains**. Users with a verified email address at one of these domains match (`example.com`). Subdomains don't match. [More](configuration.md#roles-and-access-rules). |
| `saml_service_providers[].access.groups` | list of text |  | **Groups**. Members of these groups match, including members of their subgroups. A group's own members rule can't name groups. [More](configuration.md#groups). |
| `saml_service_providers[].access.any_user` | true or false |  | **Any user**. Every user who can sign in matches. Not allowed in the admin console's rules. [More](configuration.md#roles-and-access-rules). |
| `saml_service_providers[].require_acr` | text |  | **Required ACR level**. An acr level (from acr.levels) every sign-in to the service provider must reach, with step-up when needed. Empty means no particular level. Needs `acr` set up. Example: `mfa`. [More](configuration.md#acr-levels-and-step-up). |
| `saml_service_providers[].sign_assertion` | true or false | `true` | **Sign assertions**. Signs each assertion. At least one of the assertion and the response must be signed. Advanced. |
| `saml_service_providers[].sign_response` | true or false | `true` | **Sign responses**. Signs each response. At least one of the assertion and the response must be signed. Advanced. |
| `saml_service_providers[].encrypt_assertion` | true or false |  | **Encrypt assertions**. Encrypts assertions to the service provider's encryption certificate (AES-256-GCM, the key wrapped with RSA-OAEP). Needs its metadata or certificate file. |
| `saml_service_providers[].want_authn_requests_signed` | true or false |  | **Require signed requests**. Refuses authentication requests without a valid signature from the service provider. Needs its metadata or certificate file. |
| `saml_service_providers[].allow_idp_initiated` | true or false |  | **Allow IdP-initiated sign-in**. Lets a sign-in start at Gatehouse (<issuer>/saml/sso/start?sp=...) with an unsolicited response. Leave it off unless the service provider needs it: such responses allow login CSRF and replay. [More](saml.md#idp-initiated-sign-in). |
| `saml_service_providers[].default_relay_state` | text |  | **Default relay state**. The RelayState sent with an IdP-initiated sign-in that names none, at most 80 bytes. Only with IdP-initiated sign-in allowed. Example: `/`. [More](saml.md#idp-initiated-sign-in). |
| `saml_service_providers[].theme` | text |  | **Theme**. The theme of the sign-in pages for this service provider. Empty means ui.theme. [More](theming.md#choosing-a-theme). |

## `secret_key_file`: Secret key file

A change waits for a restart.

| Key | Type | Default | What it is |
|---|---|---|---|
| `secret_key_file` | text |  | **Secret key file**. The key that encrypts stored secrets such as TOTP secrets and queued mail. Generated if missing; back it up, and give every instance the same one. Empty means `secret.key` in the data folder. Example: `/var/lib/gatehouse/secret.key`. [More](configuration.md#issuer-listen-data). |

