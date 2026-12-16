# Signing keys and algorithms

[← Back to the README](../README.md)

Gatehouse supports every asymmetric JOSE algorithm:

- ES256, ES384, ES512 (P-256, P-384, P-521)
- EdDSA (Ed25519)
- RS256, RS384, RS512
- PS256, PS384, PS512

RSA keys are generated at 3072 bits, and keys you supply must be at least 2048.

**ES256 is the default.** By default all ten are enabled. Each enabled algorithm has **its
own key file** in `signing.keys_dir`, named `es256.pem`, `eddsa.pem`, `rs256.pem`,
`ps384.pem` and so on, and generated (mode 0600) on first start. No key is ever used with
two algorithms. Every key is published in `<issuer>/jwks.json` with its `alg` and a `kid`
(its RFC 7638 thumbprint). To publish fewer keys, set `signing.algorithms`.

## Choosing per client or resource



- A resource's `signing_alg` signs the access tokens issued for it.
- A client's `signing_alg` signs its ID tokens, and its access tokens when no resource is
  requested.
- CIMD and DCR clients can ask for their ID token algorithm with
  `id_token_signed_response_alg`.
- Anything not set uses `signing.default`.
- `id_token_signing_alg_values_supported` in discovery lists the enabled algorithms.

HS\* (shared secret) and `none` are never used, and Gatehouse's own verifier refuses them.

## Rotation

Refresh tokens are opaque, so a key rotation doesn't affect them. To rotate a
key:

1. Move the current key file aside, for example
   `mv data/keys/es256.pem data/keys/es256-2026.pem`.
2. List it as `"ALG:path"` in `signing.previous_keys`:
   `previous_keys: ["ES256:data/keys/es256-2026.pem"]`. A bare path also works, with the
   algorithm inferred from the key, and RSA is taken to mean RS256.
3. Restart. Gatehouse generates a fresh `es256.pem`, or uses one you made with
   `gatehouse keygen ES256 data/keys/es256.pem`, which refuses to overwrite a file. The old
   public key stays in the JWKS.
4. Once tokens signed with the old key have expired (after `access_ttl` and `id_token_ttl`),
   remove it from `previous_keys`.

Resource servers that refetch the JWKS on an unknown `kid` need no change.

## A note on choosing

ES256 and EdDSA give small tokens and fast signing. RSA isn't broken:
RS256 is fine and is the most widely supported. Use it (per resource) when a resource
server's JWT library can only verify RSA. None of these algorithms is quantum-safe.
Post-quantum JWS algorithms are not standardized yet, and Gatehouse doesn't offer one.
