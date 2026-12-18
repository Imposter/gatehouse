# SAML 2.0

[← Back to the README](../README.md)

Gatehouse speaks SAML 2.0 in both directions, per [realm](configuration.md#realms):

- **As an identity provider** for SAML service providers (applications that only speak
  SAML: older SaaS, VPNs, wikis). They sign people in at Gatehouse, with the same sign-in
  page, second factors, acr levels, required actions, access rules and themes as OpenID
  Connect clients.
- **As a service provider** at an external SAML identity provider (ADFS, Okta, Entra ID,
  Shibboleth, ...): an [upstream](configuration.md#upstreams) of `type: saml`, next to
  OpenID Connect and OAuth 2.0 upstreams, usable for [home realm
  discovery](organizations.md#home-realm-discovery).

Both are off until configured.

## Why a library

XML signatures are where SAML implementations break: signature wrapping, canonicalization,
comments in text nodes, entity expansion, key confusion. Hand-rolling that would be unsafe,
so Gatehouse uses [`github.com/crewjam/saml`](https://github.com/crewjam/saml) (with
`russellhaering/goxmldsig` for XML-DSig and `beevik/etree`), the most used Go SAML library.
Its v0.6 line hardened exactly these areas: it verifies a signature and then only reads the
element that was signed, refuses DTDs, checks the bindings, and caches message IDs against
replay. Gatehouse uses it to parse and verify every incoming message (authentication
requests, logout requests and responses, responses and assertions) and to sign and encrypt;
it builds the outgoing responses itself so that it controls exactly what they carry, and it
adds its own checks on top (below).

## Gatehouse as an identity provider

```yaml
saml:
  idp:
    enabled: true
    # entity_id: <issuer>/saml/metadata     # the default
    # key_type: rsa                          # rsa (RSA-3072, RSA-SHA256; the default) | ecdsa
    # key_file / certificate_file            # default: saml-idp.key and .crt in signing.keys_dir, generated
    # previous_certificates: [old-idp.crt]   # still published after a rotation
    # assertion_ttl: 5m                      # 30s to 10m

saml_service_providers:
  - entity_id: https://wiki.example.com/saml/metadata
    name: Wiki                               # shown on the sign-in page
    metadata_url: https://wiki.example.com/saml/metadata   # or metadata_file
    # metadata_signing_certificate_file: wiki-metadata.crt # the metadata must then be signed with it
    # metadata_refresh: 24h
    acs_urls: [https://wiki.example.com/saml/acs]          # compared exactly
    access: {groups: [staff]}                # required: who may sign in (as for clients)
    # name_id_format: persistent             # the default | email
    # require_acr: mfa
    # sign_assertion: true                   # the default
    # sign_response: true                    # the default (at least one of the two)
    # encrypt_assertion: false
    # want_authn_requests_signed: false
    # allow_idp_initiated: false
    # default_relay_state: /
    # theme: corporate
    attributes:                              # default: mail and displayName
      - {name: "urn:oid:0.9.2342.19200300.100.1.3", friendly_name: mail, name_format: uri, user: email}
      - {name: displayName, user: name}
      - {name: roles, roles: realm}
      - {name: department, attribute: department}       # a custom user attribute
      - {name: memberOf, groups: paths}                 # names or paths, as for claim mappers
      - {name: org, org: slug}                          # needs organizations
```

A service provider without metadata is described in full: `acs_urls`, optionally `slo_url`
(HTTP-Redirect) and `certificate_file` (needed for signed requests and encryption).

| Endpoint | |
|---|---|
| `GET <issuer>/saml/metadata` | The identity provider's metadata (`application/samlmetadata+xml`): the entity ID, the signing certificates, the SSO and SLO endpoints, the NameID formats. |
| `<issuer>/saml/sso` | Single sign-on: HTTP-Redirect (`GET`) and HTTP-POST. |
| `GET <issuer>/saml/sso/start?sp=<entity ID>&RelayState=` | IdP-initiated sign-in, for service providers with `allow_idp_initiated`. |
| `<issuer>/saml/slo` | Single logout: HTTP-Redirect and HTTP-POST. |

**Authentication requests** are checked in full before anyone is asked to sign in: the
issuer must be a configured service provider; the version, `IssueInstant` (within a few
minutes) and `Destination` (this endpoint) must be right; the ACS URL, given or by index,
must be one of the service provider's, exactly, and use HTTP-POST; a signature, when
present (or required with `want_authn_requests_signed`), must verify with the service
provider's certificate; the request ID may only be used once. A request that fails gets an
error page, never a response to an unverified address.

- **NameID.** `persistent` (the default) is an opaque identifier, an HMAC of the realm, the
  service provider and the user: the same at every sign-in to that service provider and
  different at every other one, so service providers can't correlate users. `email` is the
  user's verified address (a user without one can't sign in to that service provider). A
  `NameIDPolicy` asking for another format is answered with `InvalidNameIDPolicy`.
- **Attributes** come from the user (`id`, `email` when verified, `name`, `username`), the
  realm roles, the organization of the sign-in, or any [claim mapper](configuration.md#claim-mappers)
  source (`attribute`, `groups`, `upstream_claim`, `value`).
- **`RequestedAuthnContext`**: classes that are [acr levels](configuration.md#acr-levels-and-step-up)
  must be reached, with step-up if needed (`exact` and `minimum` comparisons; others get
  `NoAuthnContext`). Other classes, such as `PasswordProtectedTransport`, are met by any
  sign-in. The assertion's `AuthnContextClassRef` is the session's acr level, or
  `PasswordProtectedTransport` after a password, or `unspecified`.
- **`ForceAuthn`** asks for a fresh sign-in, as `prompt=login`. **`IsPassive`** never shows a
  page: without a session that can answer it, the response is `NoPassive`.
- **Access**: a user the service provider's `access` doesn't admit gets a `RequestDenied`
  response.
- **Responses** are posted to the ACS URL by a small form that submits itself with a script
  served from Gatehouse (`/saml/post.js`), so the page's Content Security Policy needs no
  inline script; its `form-action` allows only that ACS URL's origin. The response and the
  assertion are signed as configured; error responses are always signed. With
  `encrypt_assertion`, the assertion is encrypted to the service provider's encryption
  certificate with AES-256-GCM and the key wrapped with RSA-OAEP.
- Every response, refusal and logout is in the [audit log](admin.md) (`saml_assertion_issued`,
  `saml_request_rejected`, `logout`), refusals also as the `security.saml_rejected`
  [webhook](observability.md#webhooks), and both directions are counted in the
  `gatehouse.saml_messages` [metric](observability.md#metrics).

### IdP-initiated sign-in

With `allow_idp_initiated: true`, a link to `<issuer>/saml/sso/start?sp=<entity ID>` signs
the user in and posts an unsolicited response (no `InResponseTo`) to the service provider's
first ACS URL, with `RelayState` (at most 80 bytes) or `default_relay_state`.

It is off by default for a reason: an unsolicited response can't be tied to a sign-in the
browser started, so a service provider that accepts them can be made to sign a victim in to
the attacker's account (login CSRF), and a captured response can be replayed anywhere until
it expires unless the service provider remembers assertion IDs. Turn it on only for service
providers that need it and keep `assertion_ttl` short.

### Single logout

A service provider's `LogoutRequest` (Redirect or POST, signed if its metadata has a
certificate) ends the Gatehouse sessions it names by `SessionIndex` (each must belong to the
request's NameID), or else the browser's own session. Gatehouse answers with a signed
`LogoutResponse` to the service provider's SLO endpoint.

Ending a session also tells its other participants:

- OpenID Connect clients with [back-channel logout](configuration.md#back-channel-logout)
  get their logout tokens, as for any other logout.
- SAML service providers whose metadata has a **SOAP** single logout endpoint get a signed
  `LogoutRequest` over the back channel, from the same retried outbox.

Limitations: front-channel logout propagation (redirecting the browser through every
service provider in turn) isn't done, so a SAML service provider with only a Redirect or
POST logout endpoint isn't told when a session ends elsewhere: its own session lasts until
it expires. Keep service provider sessions short if that matters.

### Impersonation

A session where an operator [signs in as a user](admin.md#impersonation) can't sign in to
SAML service providers: the request gets an error page. SAML has no standard way to say
"this is an admin acting as the user" (no `act` claim), so a service provider couldn't tell
the operator from the user, and its own audit log would blame the user.

## Gatehouse as a service provider (SAML upstreams)

```yaml
upstreams:
  - id: corp
    name: Corporate sign-in
    type: saml
    saml:
      metadata_url: https://idp.corp.example/metadata       # or metadata_file (pins the IdP)
      # metadata_signing_certificate_file: idp-metadata.crt
      # idp_entity_id: https://idp.corp.example             # when the metadata lists several
      # entity_id: <issuer>/saml/sp/corp                    # the default
      # require_signed: either                              # either | response | assertion | both
      subject: employeeID          # default: the NameID (persistent or unspecified, never transient)
      email: mail
      name: displayName
      groups: memberOf             # kept as the groups upstream claim, for claim mappers
      # trust_email: false
      # sign_requests: true
      # key_file / certificate_file  # default: saml-sp.key and .crt in signing.keys_dir, generated
      # previous_key_files: []       # still tried for decryption after a rotation
```

At the identity provider, register:

| | |
|---|---|
| Entity ID and metadata | `<issuer>/saml/sp/<upstream id>` (the metadata is served there) |
| Assertion consumer service | `<issuer>/saml/acs/<upstream id>`, HTTP-POST |

Responses are checked strictly; anything that fails is refused (and audited as
`saml_response_rejected`):

- the document has no DTD or entity declarations (no XXE or entity expansion) and exactly
  one assertion, plain or encrypted;
- the signatures required by `require_signed` verify with the identity provider's
  certificates, and only signed content is read (no signature wrapping); an unsigned
  response is always refused;
- `Destination` and the subject confirmation's `Recipient` are this ACS URL; the audience is
  Gatehouse's entity ID; the issuer is the identity provider; the confirmation method is
  bearer; `NotBefore`, `NotOnOrAfter` and `SessionNotOnOrAfter` hold (with a little clock
  skew);
- `InResponseTo` is the ID of a request this browser started: unsolicited (IdP-initiated)
  responses are refused, and a response for another browser's sign-in fails;
- each assertion ID is accepted once (replay);
- the NameID is read from the verified element, so a comment inside it (`alice@corp<!---->.evil`)
  can't truncate it; transient NameIDs and emails are not accepted as the subject.

The email is only kept as verified with `trust_email`, as for other upstreams. `prompt=login`
and `max_age` from the client send `ForceAuthn`. Gatehouse doesn't send logout requests to
SAML identity providers: signing out of Gatehouse ends only the Gatehouse session.

## Admin console

The console's **SAML** page lists the identity provider's entity ID and metadata URL and every
service provider with its ACS URLs, metadata source, NameID format, attributes and options
(read-only: service providers are configured in the YAML). The admin API equivalent is
`GET /admin/api/v1/saml`.
