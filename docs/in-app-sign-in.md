# In-app sign-in

[← Back to the README](../README.md)

Your own native apps can sign people in on their own screens, without opening a browser. The
app asks for the password or code itself and sends it to Gatehouse, one step at a time, and
gets an authorization code at the end.

**Prefer the browser** unless leaving the app really hurts your users. In the browser, people
type their password only at your sign-in page, every provider works, and one sign-in serves all
your apps. In-app sign-in gives that up for a smoother screen. It is off unless you turn it on
for a client.

It follows the IETF draft [OAuth 2.0 for First-Party Applications](https://datatracker.ietf.org/doc/draft-ietf-oauth-first-party-apps/)
(`draft-ietf-oauth-first-party-apps-04`). The draft isn't an RFC yet, so details may still
change, and it leaves what the app sends and is told (below) to each server.

- [Turning it on](#turning-it-on)
- [What works in the app](#what-works-in-the-app)
- [The protocol](#the-protocol)
- [Continuing in the browser](#continuing-in-the-browser)
- [Passkeys](#passkeys)
- [App attestation](#app-attestation)
- [Sessions and signing out](#sessions-and-signing-out)
- [What is and isn't protected](#what-is-and-isnt-protected)

## Turning it on

```yaml
clients:
  - client_id: example-app
    name: Example
    redirect_uris: [com.example.app:/callback]   # for sign-ins that continue in the browser
    access: {any_user: true}
    first_party: true
    in_app_sign_in: true
    # attestation: {...}                         # see App attestation
    # passkey_origins:                           # see Passkeys
    #   - https://example.com
    #   - android:apk-key-hash:...
```

- `first_party: true` alone doesn't turn it on: skipping a consent page is a much smaller
  thing than collecting passwords. `in_app_sign_in` needs both.
- Only configured clients (in the file, or made in the console) can have it, never
  metadata-document or registered ones.
- It can't be combined with `require_signed_request_object` or
  `backchannel_logout_session_required`.
- PKCE (S256) and [DPoP](configuration.md#dpop-proof-of-possession) are always required. The
  app's access tokens are bound to its key, so **the APIs it calls must accept DPoP** (the
  [Go verifier](resource-servers.md) does).
- Discovery lists `authorization_challenge_endpoint` when a client has it.

## What works in the app

| | In the app | In the browser |
|---|---|---|
| First step | Password (local accounts and [directories](directory.md#ldap-and-active-directory)), [emailed code](configuration.md#local-accounts), passkey | Google, Apple, SAML and other providers, [organizations](organizations.md) with a provider, emailed links |
| Second step | Authenticator app, recovery code, passkey, text message, emailed code, and step-up to an [ACR level](configuration.md#acr-levels-and-step-up) | |
| Signing up | With an emailed code, where `local.email_code.signup` is on | With a password |
| Everything else | | Password reset, [captchas](configuration.md#captcha), terms and other required actions, choosing between organizations |

Whatever the app can't do is answered with `redirect_to_web`: see
[Continuing in the browser](#continuing-in-the-browser).

With a captcha on `password_login` or `email_code` in `always` mode, those sign-ins always go
to the browser. `after_failures` keeps the app usable and still stops automated guessing.

## The protocol

`POST <issuer>/authorize-challenge`, form-encoded, with a `DPoP` header (a fresh proof for this
URL, always from the same key) on every request. A confidential client authenticates as at the
token endpoint. Requests from web pages are refused.

### Starting

The first request has the parameters of an authorization request: `client_id`,
`response_type=code`, `code_challenge`, `code_challenge_method=S256`, and as needed `scope`,
`resource`, `nonce`, `acr_values`, `max_age`, `organization` and `ui_locales`. Send a
`redirect_uri` (and `state`) too, so a sign-in can continue in the browser.

```http
POST /authorize-challenge HTTP/1.1
Host: auth.example.com
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs...

client_id=example-app&response_type=code&scope=openid+email&code_challenge=...&code_challenge_method=S256&redirect_uri=com.example.app%3A%2Fcallback
```

```http
HTTP/1.1 403 Forbidden

{"error": "insufficient_authorization", "auth_session": "q0Zt...",
 "step": "sign_in", "methods": ["password", "email_code", "passkey"]}
```

### Steps

Each further request has the `auth_session` and one `auth_method`:

| Step | `auth_method` | Send | |
|---|---|---|---|
| `sign_in` | `password` | `username`, `password` | `username` is the email address, or a directory's username |
| `sign_in` | `email_code` | `username` | Sends a code. The answer is the same for any address |
| `sign_in` | `email_code` | `otp` | The code from the email |
| `sign_in`, `second_factor` | `passkey` | nothing | The answer has the WebAuthn options in `passkey` |
| `sign_in`, `second_factor` | `passkey` | `credential` | The authenticator's answer, as WebAuthn JSON |
| `second_factor` | `totp`, `recovery` | `otp` | |
| `second_factor` | `sms`, `email` | nothing | Sends a code |
| `second_factor` | `sms`, `email` | `otp` | The code |

The first request may include the first step, which saves a round trip: do it when your screen
asks for the email and password at once. Every request counts toward `rate_limits.login` (20 a
minute per network by default), so raise that if many of your users share one address, as on a
mobile carrier. The answer to a request is one of:

| Status | `error` | What to do |
|---|---|---|
| 200 | | Done: redeem `authorization_code` |
| 403 | `insufficient_authorization` | Take the `step` with one of the `methods`. `reason` says what was wrong with the last try, `code_sent` that a code is on its way |
| 403 | `redirect_to_web` | [Continue in the browser](#continuing-in-the-browser). `reason` says why |
| 400 | `invalid_session` | The `auth_session` ended (finished, expired after `tokens.interaction_ttl`, or 40 requests): start again |
| 400 | `access_denied`, `unmet_authentication_requirements` | The account may not use the app, or can't reach the level asked for |
| 400 | `use_fresh_attestation`, `invalid_client_attestation` | Get a new [client attestation](#app-attestation), then send the request again with it |
| 400 | `use_dpop_nonce` | Try again with the nonce in the `DPoP-Nonce` header |
| 400, 401 | `invalid_request`, `invalid_dpop_proof`, `unauthorized_client`, ... | A mistake in the app or its configuration |
| 429, 503 | `temporarily_unavailable` | Wait (`Retry-After`) and try again |

`reason` with `insufficient_authorization` is `invalid_credentials` (a wrong password, no
account or a locked one: they aren't told apart), `invalid_code`, `passkey_failed`,
`no_passkey`, `invalid_email`, `email_unverified` (a confirmation link was sent: open it, then
send the password again), `locked` (too many wrong second-step codes), `rate_limited`,
`sms_failed`, `phone_not_allowed` or `method_unavailable`. Treat one you don't know as a failed
try.

### The code

```json
{"authorization_code": "SplxlOBeZQQYbYS6WxSbIA"}
```

Redeem it at the token endpoint as usual, with the `code_verifier`, a DPoP proof from the same
key, and the `redirect_uri` if the first request had one. Refreshing works as for any client,
with proofs from that key.

[`examples/in-app-sign-in-go`](../examples/in-app-sign-in-go/main.go) is a command-line app
that does all of this with the Go standard library.

## Continuing in the browser

```json
{"error": "redirect_to_web", "reason": "required_actions",
 "request_uri": "urn:ietf:params:oauth:request_uri:...", "expires_in": 60}
```

Open the system browser (`ASWebAuthenticationSession`, a Custom Tab), never a web view, at
`<issuer>/authorize?client_id=...&request_uri=...`, and take the code from the redirect.
Redeem it with the same `code_verifier` and key. Without a `redirect_uri` in the first request
there is no `request_uri`: start a normal authorization request instead.

The person signs in again there, even if the browser has a session (it may be someone else's);
only with `consent`, or `no_method` before any step, does an existing session do. Gatehouse doesn't hand a half-finished sign-in to the browser,
because a link that carries one could be sent to somebody else.

`reason` is `attestation` ([App attestation](#app-attestation)), `captcha`, `provider` (the address or organization signs in with one),
`required_actions`, `organization` (choose one; an app that knows it sends `organization`),
`consent` (`prompt=consent`) or `no_method` (nothing the app can do is available). Apps can also
open the browser on their own, for "Sign in with Google", signing up or a forgotten password.

## Passkeys

An app can use the passkeys people made on your sign-in page, if the platform and Gatehouse
both know the app is yours:

1. Publish the association files on the passkey RP ID's host (`passkeys.rp_id`, the issuer's
   host by default). Gatehouse doesn't serve them; add them in your proxy.
   - Apple: `/.well-known/apple-app-site-association`, with the app under `webcredentials`,
     and the Associated Domains entitlement `webcredentials:<rp id>` in the app.
   - Android: `/.well-known/assetlinks.json`, with the package name and signing certificate.
     With Play App Signing, that is Google's signing certificate, not your upload key.
2. List where the app's answers come from in `passkey_origins`:
   - Apple: `https://<rp id>`.
   - Android: `android:apk-key-hash:` and the unpadded base64url SHA-256 of the signing
     certificate.

Answers from other origins are refused. An Android origin is the app's alone, and is refused on
the sign-in page. The Apple one isn't: an app's answer looks the same as that of a web page at
`https://<rp id>`, so listing it also trusts the pages there (with the default RP ID, that is the
sign-in page itself). Without `passkey_origins`, the app isn't offered passkeys. An
account whose only second step is a passkey then goes to the browser.

## App attestation

A client ID can be copied out of your app. With app attestation, the phone's platform vouches
that a request comes from a genuine copy of the app, not from a script, a changed build or
another app. It is off unless you set it up:

```yaml
clients:
  - client_id: example-app
    # ...
    in_app_sign_in: true
    attestation:
      mode: report                               # then required
      apple_app_ids: [ABCDE12345.com.example.app]
      android_packages: [com.example.app]
      android_certificates: ["AB:CD:..."]        # SHA-256
```

| `mode` | |
|---|---|
| `required` | The default. In-app sign-in without a valid attestation continues in the browser (`redirect_to_web`, reason `attestation`), so nobody is locked out. The app must also attest itself to redeem the code and to refresh. |
| `report` | Nothing is refused. The `login` event in the audit log says `attestation: verified`, `missing` or `invalid`: the sign-in as a whole, so one request without it is enough for `missing`. For a grant that was attested, `grant_created` and `token_refreshed` say the same of the token request. |

**Start with `report`** and look at the audit log for a while: some genuine devices can't attest.
After you switch to `required`, grants made with an attestation need one to refresh, so check that
`token_refreshed` says `verified` too. Grants made without one go on refreshing without.

It stops programs that pretend to be your app. It doesn't stop a fake app from collecting
passwords and using them elsewhere (passkeys do), and someone who has broken into their own phone
may get around it.

### How it works

The app shows a *client attestation*: a signed JWT saying that a key belongs to a genuine
instance of the client, as in [OAuth 2.0 Attestation-Based Client Authentication](https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/)
(draft 12, not an RFC yet). The key is the app's DPoP key, and the DPoP proof shows the app
has it (the draft's `dpop_combined`).

```http
POST /authorize-challenge HTTP/1.1
OAuth-Client-Attestation: eyJ0eXAiOiJvYXV0aC1jbGllbnQtYXR0ZXN0YXRpb24rand0Iiwi...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs...
```

Send both with every request to `/authorize-challenge`, and with the token requests. Discovery
lists `challenge_endpoint` and `client_attestation_pop_methods_supported`.

Gatehouse makes client attestations itself, from the platform's evidence:

1. `POST <issuer>/attestation-challenge` (no body) returns `{"attestation_challenge": "..."}`. It
   works once, for 5 minutes.
2. Make the evidence for that challenge, as below.
3. `POST <issuer>/attestation` with it as JSON and a `DPoP` proof from the app's key. The answer is
   `{"client_attestation": "...", "expires_in": 3600}`.

Get a new one before it expires. The draft leaves steps 1 to 3 to each server, so this part is
Gatehouse's own.

| Error from `/attestation` | |
|---|---|
| `use_attestation_challenge` | The challenge is unknown, used or expired: use the new one in the `OAuth-Client-Attestation-Challenge` header |
| `use_fresh_attestation` | Gatehouse knows nothing of this key: send the evidence of a first time |
| `invalid_client_attestation` | The evidence was refused. The reason is in the audit log (`app_attestation_failed`), not in the answer |
| `temporarily_unavailable` (503) | Google's list of revoked keys can't be reached. Try later |

### Apple

[App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity),
on iPhone and iPad. Check `DCAppAttestService.shared.isSupported` first.

`clientDataHash` is the SHA-256 of the challenge, a dot (`.`) and the DPoP key's thumbprint
(RFC 7638, base64url), as UTF-8 text. That ties the evidence to the key.

- The first time: `generateKey`, then `attestKey` with that hash. Send
  `{"client_id", "platform": "apple", "challenge", "key_id", "attestation"}`, with the key ID as
  Apple returns it and the attestation in base64.
- After that: `generateAssertion` with the same key, and
  `{"client_id", "platform": "apple", "challenge", "assertion"}`. This needs nothing from Apple.

Apps from the App Store, TestFlight, enterprise and ad hoc distribution and Developer ID are
accepted. `apple_development: true` adds builds run from Xcode: use it only for testing.

Macs have App Attest from macOS 27. Gatehouse accepts them with System Integrity Protection and
full security on, as Apple asks, but this is untested: rely on it only after trying it.

Turning `apple_development` off, or removing an app ID, also ends renewals for keys attested before.

### Android

[Hardware key attestation](https://developer.android.com/privacy-and-security/security-key-attestation),
on devices with secure hardware, a locked bootloader and the maker's own system.

- The first time: make the app's DPoP key (P-256, for signing only) in the Android Keystore with
  `setAttestationChallenge`, passing the challenge as UTF-8 bytes. Send
  `{"client_id", "platform": "android", "challenge", "certificates"}`, with the key's certificate
  chain from `getCertificateChain`, each in base64 DER, the key's own first.
- After that: `{"client_id", "platform": "android", "challenge"}` is enough. The key can't leave the
  hardware, and Gatehouse checks again that Google hasn't revoked it.

`android_certificates` are SHA-256 fingerprints of your signing certificates. With Play App
Signing, take the *app signing key certificate* from the Play Console, not the upload key's. Remove
one, and copies of the app signed with it can't renew their attestation either.

Gatehouse fetches Google's list of revoked keys from `android.googleapis.com` once a day, so it
needs to reach that host. It uses a copy up to a week old if it can't.

### Your own attester

If a service of your own checks the app already (with Play Integrity, say), it can sign the client
attestations. Set `jwks_uri` or `jwks` to its public keys, alone or beside the settings above. Each
JWT needs:

- `typ`: `oauth-client-attestation+jwt`, and an asymmetric signature
- `sub`: the client ID
- `cnf.jwk`: the app's public DPoP key
- `iat` and `exp`. Gatehouse takes none older than 24 hours, whatever `exp` says.

### Limits

- Desktop apps on Windows and Linux have nothing to attest with, so they go to the browser with
  `required`.
- Gatehouse trusts Apple's root and Google's two from the time of its release. A new one needs an
  update.

## Sessions and signing out

- An in-app sign-in makes no browser session, sets no cookie and signs nobody in to another
  app. What lasts is the app's grant.
- The grant is listed under the connected apps on the account page and in the console. It ends
  like any other: disconnected there, a password change or reset, the account disabled, reuse of
  a refresh token, or its lifetime. (For the minute until its code is redeemed, the sign-in also
  shows among the sessions.)
- To sign out, the app revokes its refresh token at `/revoke` and forgets its key.
- [Back-channel logout](configuration.md#back-channel-logout) tokens for these sign-ins name the
  user (`sub`), not a session.
- `auth_session` ends with the sign-in. For [step-up](configuration.md#acr-levels-and-step-up),
  the app starts again with `acr_values`.
- Every step is audited as in the browser. The `login` event has `in_app: true`, and
  `login_continued_in_browser` records someone sent to the browser after a right password.

## What is and isn't protected

The endpoint runs the sign-in page's own code for each step. So it has the same limits per
network (`rate_limits.login`, shared with the page) and per account, the same lockout, captcha
policy, second-factor and ACR rules, required actions, access rules and organizations, and the
same answers for an address without an account.

- **Stolen codes, sessions and tokens are useless elsewhere.** The `auth_session`, the code, and
  the access and refresh tokens are all bound to the app's DPoP key. Keep it in the Secure Enclave or
  Android Keystore.
- **Gatehouse can't tell your app from a copy.** A public client's ID is in the app for anyone to
  read, and a DPoP key proves only that the same key is being used, not whose app it is. Anyone
  can write a program that talks to this endpoint as your app. It gets nothing without someone's
  credentials, and guesses are held back as everywhere, but use a captcha in `after_failures`
  mode. [App attestation](#app-attestation) closes most of this gap.
- **Phishing gets easier.** People learn to type their password into an app, and a fake app looks
  just like the real one. Passkeys can't be phished that way: the platform gives them only to the
  app your association files name. Prefer them.
- **The app sees the password.** A compromised app, or a library in it, can take it. Don't log
  requests to this endpoint, in the app or in a proxy.
- **Not for web pages.** Requests a browser sends are refused.
- With several apps, use the same sign-in screens in each.
