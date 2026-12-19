# Integrating a resource server

[← Back to the README](../README.md)

This applies to any API that accepts Gatehouse access tokens.

## URLs

| What | URL |
|---|---|
| OpenID discovery | `<issuer>/.well-known/openid-configuration` |
| OAuth AS metadata (RFC 8414) | `/.well-known/oauth-authorization-server<issuer path>` |
| JWKS | `<issuer>/jwks.json` |
| Introspection (RFC 7662) | `<issuer>/introspect` |

For `issuer: https://auth.example.com` these are
`https://auth.example.com/.well-known/openid-configuration`,
`https://auth.example.com/.well-known/oauth-authorization-server` and
`https://auth.example.com/jwks.json`. With an issuer path (`https://example.com/auth`),
Gatehouse also answers the other two forms:
`https://example.com/.well-known/oauth-authorization-server/auth` and
`https://example.com/.well-known/openid-configuration/auth`, as well as
`https://example.com/auth/.well-known/oauth-authorization-server`. The JWKS is then at
`https://example.com/auth/jwks.json`.

## Checks

Every request needs these checks:

1. **Header.** `typ` is `at+jwt`, which is how you tell an access token from an ID token.
   `alg` must be on your allowlist of asymmetric algorithms (never HS\* or `none`), and must
   equal the `alg` of the JWK found by `kid`.
2. **Signature.** It verifies against the JWKS. Refetch the JWKS when a `kid` is unknown
   (rate-limit the refetches), so key rotations need no restart.
3. **`iss`** equals the issuer exactly.
4. **`aud`** is a single string and equals your resource URL exactly, as configured, with
   no trailing slash. A token for another resource must be refused.
5. **`exp`** and **`nbf`** hold, with at most 30 seconds of leeway.
6. **`scope`** (space-separated) contains what the endpoint needs.

## Claims

| Claim | |
|---|---|
| `sub` | The stable Gatehouse user ID. It is not the upstream subject, and it doesn't change when people link or unlink providers. For a client's own token (client credentials), the `client_id`. |
| `client_id` | The OAuth client, for example a metadata document URL or `notes`. |
| `scope` | Granted scopes, space-separated. |
| `roles` | Realm role names from `roles` (by rule, group, assignment or `includes`). Omitted when there are none. |
| `resource_access` | The audience's own [roles](configuration.md#client-and-resource-roles): `{"<your resource URL>": {"roles": [...]}}`. Only your resource's roles are there; omitted when the user has none. |
| `groups` | The user's [groups](configuration.md#groups), when the client takes the `groups` scope and it was granted: names, or `/parent/child` paths. |
| `org_id`, `org_slug`, `org_name`, `org_roles` | The [organization](organizations.md) the sign-in is for, and the user's roles in it (the base role first). Absent when the sign-in isn't for one. Check `org_id` for tenant isolation: it is stable; slugs and names can change. |
| other claims | Claims your resource's (or the client's, without a resource) [claim mappers](configuration.md#claim-mappers) add. They never replace the claims above. |
| `grant_id` | The grant, which is what users and admins revoke. Every token issued for a user has one; a client's own token has none. |
| `email`, `email_verified` | Present only when the `email` scope was granted and the email is verified. Add `email` to a resource's `scopes` if its server needs the address. |
| `auth_time` | When the user signed in. |
| `acr` | The [acr level](configuration.md#acr-levels-and-step-up) the sign-in reached, when levels are configured. |
| `amr` | How the user signed in, as RFC 8176 method references ([Accounts](accounts.md#sign-in-methods-in-tokens-amr)): `mfa`, `otp` or `hwk` mean a second factor or a passkey (`claims.SecondFactor()` in the Go package). A refreshed token keeps the `amr` of the sign-in that made the grant. Grants made before access tokens carried `amr` have none: to require a second factor, refuse tokens whose `amr` doesn't show one, and tokens with no `amr`. |
| `iat`, `nbf`, `exp`, `jti` | `exp` is 10 minutes after `iat` by default. |
| `cnf` | `{"x5t#S256": ...}` when the token is bound to the client's TLS certificate (RFC 8705). Accept it only on a connection with that certificate: the base64url SHA-256 of its DER. `{"jkt": ...}` when it is bound to a DPoP key (RFC 9449): see [DPoP](#dpop). A token can carry both. |
| `act` | Set on a token from a [token exchange](configuration.md#token-exchange) in which a service acts for the user: `{"sub": "<the acting client>"}`, with the earlier actor nested in its own `act` when the user's token was itself exchanged. `sub` is still the user, `client_id` the acting client. Absent on the user's own tokens (and on impersonation). |

Revoking a grant stops refreshes at once. An access token that was already issued stays
valid until its `exp`, unless the resource server checks with Gatehouse.

**Tokens without a user.** A service client gets tokens for itself with the client
credentials grant. They have `sub` equal to `client_id`, no `grant_id` and no `auth_time`.
If your API treats `sub` as a user, refuse them (the `verifier` package does unless
`AcceptClientTokens` is set).

## DPoP

A client that sends a DPoP proof (RFC 9449) to the token endpoint gets an access token bound
to its key: `token_type` is `DPoP` and the token has `cnf.jkt`, the key's SHA-256 thumbprint
(RFC 7638). It is sent as `Authorization: DPoP <token>` with a `DPoP` header holding a fresh
proof, and is worthless without the key. For such a token, check, besides the checks above:

1. The scheme is `DPoP` (a token with `cnf.jkt` sent as `Bearer` is refused; a token without
   it sent as `DPoP` too), and there is exactly one `DPoP` header.
2. The proof is a JWS with `typ: dpop+jwt`, an asymmetric `alg`, and a public `jwk` header it
   verifies with. The JWK's thumbprint equals `cnf.jkt`.
3. `htm` is the request method and `htu` the URL the client called, without query and
   fragment (compare them normalised: scheme and host in lower case, no default port). Behind
   a proxy that is the public URL, not the one your server sees.
4. `iat` is recent (a few minutes), `ath` is the base64url SHA-256 of the access token, and the
   `jti` hasn't been seen for this key before (remember it until the proof would be too old).

Answer failures with `401` and `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256 ..."`
(or `invalid_token`). Server nonces (`use_dpop_nonce`) are optional; the Go verifier doesn't
issue them. Advertise `dpop_signing_alg_values_supported` in the resource metadata, and
`dpop_bound_access_tokens_required: true` if bearer tokens aren't accepted.

## Introspection

To check a token with Gatehouse (to see a revocation before `exp`, say), give the resource
`introspection` credentials in the [config](configuration.md#resources) and call:

```sh
curl -u notes-api:$SECRET -d token=$ACCESS_TOKEN https://auth.example.com/introspect
```

The answer is `{"active": true, "sub": ..., "client_id": ..., "scope": ..., "aud": ..., "exp": ..., ...}`
for a valid access token issued for your resource. It reflects revoked grants, disabled
users and revoked client tokens at once. Anything else (an invalid token, one for another
resource, a refresh token) is `{"active": false}`. A DPoP-bound token's answer has
`"token_type": "DPoP"` and `cnf.jkt`: check its proof as above. Introspection costs a request per token, so
cache answers briefly or use it only where revocation must take effect at once.

## Protected resource metadata and the 401

Serve RFC 9728 metadata at `/.well-known/oauth-protected-resource<path of the resource URL>`.
For `https://api.example.com/notes`, that is `https://api.example.com/.well-known/oauth-protected-resource/notes`:

```json
{
  "resource": "https://api.example.com/notes",
  "authorization_servers": ["https://auth.example.com"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["notes:read"]
}
```

Answer a request without a valid token with `401` and:

```
WWW-Authenticate: Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/notes"
```

Add `error="invalid_token"` when a token was sent but failed the checks. Answer missing
scopes with `403` and `error="insufficient_scope"`.

## Go: the `verifier` package

```go
import "github.com/Imposter/gatehouse/verifier"

v, err := verifier.New(verifier.Config{
	Issuer:          "https://auth.example.com",
	Audience:        "https://api.example.com/notes",
	ResourceName:    "Notes API",
	ScopesSupported: []string{"notes:read"},
	// Algorithms: default all ten asymmetric ones; Leeway: default 30s
	// AcceptClientTokens: accept client-credentials tokens (no user); default false
	// ClientCertificate: where a certificate-bound token's certificate comes from;
	//   default the request's TLS peer certificate
	// RequireDPoP: accept DPoP-bound tokens only; default false (bearer tokens too)
	// RequestURL: the public URL of a request, a DPoP proof's htu; default from r.TLS and r.Host
	// DPoPReplay: where used proofs are remembered; default in memory (share one across instances)
})
mux.Handle("GET /.well-known/oauth-protected-resource/notes", v.MetadataHandler())
mux.Handle("/notes/", v.Middleware(notesHandler, "notes:read"))   // required scopes are optional

// in a handler:
claims := verifier.FromContext(r.Context())   // claims.Subject, claims.HasRole("admin"), ...
```

The package makes every check above. It refetches the JWKS on an unknown `kid` (at most
every 30 seconds) and serves the metadata document. `Middleware` writes the
`WWW-Authenticate` challenges (`Bearer` and `DPoP`), refuses a certificate-bound token without
its certificate, and a DPoP-bound token without a valid proof of its key. `v.VerifyRequest(r)`
does the same without the middleware; `v.Verify(ctx, raw)` checks the token alone (then check
`claims.BoundTo(cert)` and `v.CheckDPoP(r, raw, claims)` yourself).
There is a runnable example in
[`examples/resource-server-go`](../examples/resource-server-go/main.go).

## Step-up

When a token's sign-in is too weak or too old for an action, answer as RFC 9470 says:
`401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication",
acr_values="...", max_age=...`. The client then sends the user to `/authorize` with those
`acr_values` and `max_age`, and Gatehouse steps the sign-in up. With the Go package:

```go
need := verifier.StepUp{ACRValues: []string{"urn:example:acr:mfa"}, MaxAge: 15 * time.Minute}
mux.Handle("POST /notes/{id}/share", v.Middleware(v.RequireStepUp(shareHandler, need)))

// or by hand:
if c := verifier.FromContext(r.Context()); !c.HasACR("urn:example:acr:mfa") || !c.AuthenticatedWithin(15*time.Minute) {
	v.InsufficientUserAuthentication(w, need)
	return
}
```

List every level that is good enough in `ACRValues` (they are compared by name).

## Python

[`examples/resource-server-python/check_token.py`](../examples/resource-server-python/check_token.py)
does the same with PyJWT: `GatehouseVerifier(issuer, audience)(token)`, plus a
`www_authenticate()` helper. It accepts every asymmetric algorithm Gatehouse signs with and
requires the token's `alg` to match the algorithm of the key it names. It doesn't check DPoP
proofs, so it refuses DPoP-bound tokens.
