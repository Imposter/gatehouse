# Security

[← Back to the README](../README.md)

How Gatehouse handles requests, tokens and the browser, and how it protects sign-in.

## Authorization requests

- Only the authorization code flow, and PKCE with `S256` is required for every client,
  confidential ones too, unless a confidential client is set to `pkce: optional` for an app
  that can't send a challenge ([PKCE](configuration.md#pkce)). Public clients can't be.
  `plain` is refused, and a challenge that is sent is always checked. A `code_verifier` for
  a code issued without a challenge is refused (RFC 9700 §2.1.1).
- Redirect URIs must match exactly. The one exception is a loopback `http` URI
  (`localhost`, `127.0.0.1`, `[::1]`), which matches on any port (RFC 8252 §7.3).
- Every authorization response carries `iss` (RFC 9207), and `state` when the client sent
  one.
- Until the client and redirect URI are verified, errors appear on Gatehouse's own error
  page and are never redirected.
- Repeated parameters are refused.
- Request objects (`request`, RFC 9101) must be signed with an asymmetric algorithm by one of
  the client's registered keys (`jwks`, `jwks_uri`); unsigned (`none`) and encrypted ones are
  refused. `iss` is the `client_id`, `aud` the issuer and nothing else, `exp` at most 10
  minutes away, and a `jti`, if present, is accepted once. Only the request object's
  parameters count.
- `request_uri` takes only the URNs the PAR endpoint (RFC 9126) hands out: Gatehouse never
  fetches a request object from a URL. A pushed request is stored hashed, works once, for 60
  seconds by default, and only for the client that pushed it (which authenticated to push
  it). `par.required` and the per-client settings turn plain requests away.
- With `response_mode=jwt` (JARM), the response, errors included, is a JWT signed with the
  client's ID token algorithm, for the client (`aud`), valid for 2 minutes.

## Tokens

- Access tokens are JWTs with `typ: at+jwt` (RFC 9068). They live 10 minutes.
- Refresh tokens are opaque random strings, and only their SHA-256 hash is stored.
- A refresh token is rotated every time it is used. If a used one comes back, Gatehouse
  revokes the whole grant (the token family). A replayed authorization code revokes its
  grant the same way.
- Refresh tokens have a sliding lifetime (14 days unused) and an absolute one (90 days per
  grant).
- On every refresh, Gatehouse checks again that the user is enabled and that the access
  rules still allow them.
- Tokens are signed with asymmetric keys only. HS\* and `none` are never used.
- DPoP (RFC 9449): with a proof at the token endpoint, the access token is bound to the
  proof's key (`cnf.jkt`, `token_type: DPoP`), and a public client's refresh tokens are bound
  to it too. Proofs must be `dpop+jwt`, asymmetric, with a public `jwk` (RSA at least 2048
  bits), match the method and the URL under the issuer, be at most 5 minutes old, and each
  `jti` is accepted once per key. A code requested with `dpop_jkt` (or pushed with a proof)
  needs a proof from that key. Server nonces (`dpop.require_nonce`) are sealed with the
  secret key and expire after 5 minutes. Userinfo takes a bound token only with the `DPoP`
  scheme and a proof with its `ath`.

## Client authentication

- Clients authenticate with a secret (stored as its SHA-256 hash and compared in constant
  time), a signed JWT (`private_key_jwt`) or a TLS certificate. `client_secret_jwt`, which
  signs with the shared secret, is not supported. A request may use one method only, and
  only the method its client is registered for.
- Client assertions must be signed with an asymmetric algorithm whose key type matches,
  have `iss` and `sub` equal to the `client_id`, an `aud` that names this server only, and
  an `exp` at most 5 minutes away. Each `jti` is accepted once (remembered until `exp`).
- Keys at a `jwks_uri` are fetched over https with no redirects, a size and time limit, and
  never from a non-public address. Key sets with private or symmetric keys are refused.
- Client certificates come only from a trusted proxy's header. `tls_client_auth`
  certificates must chain to `mtls.ca_file` for client authentication and carry the
  registered name; self-signed ones must hold a registered key.
- Only confidential clients may introspect tokens, and see their own. Resource servers see
  only access tokens issued for them.
- Token exchange is refused unless the exchanging client is confidential and its
  `token_exchange` policy names both the client the user's token came from and the target
  resource. Without an `actor_token` (an active token of the exchanging client's own) it is
  impersonation, refused unless the policy allows it. The new token can't outlive the one
  exchanged, ends with the user's grant, and carries no refresh token.
- Device codes and user codes are stored hashed. User codes are eight characters from a
  20-letter alphabet (about 34 bits), expire after 10 minutes, and each network may enter 10
  wrong ones a minute. The approval page shows the client and a warning against codes
  someone else sent (RFC 8628 §5.4), whatever the user approved before. Only `first_party`
  clients skip it: for them the user typing the code, or for a code that came in a link,
  seeing the client's name and a warning and clicking Continue, followed by the sign-in, is
  the approval. A link alone never approves anything. That leaves the user's attention at
  that one step as the defence against someone sending them a code for a device of theirs,
  so `first_party` on a device client is a trade-off to make only for your own apps. Polling
  faster than the interval gets `slow_down`, and a device code works once.
- Logout tokens and CIBA pings wait in the database and are delivered in the background with
  a 10-second timeout, no redirects and at most 4 KiB of the answer read. Configured clients'
  URLs are trusted configuration; metadata-document and registered clients' are reached only
  at public addresses (the same guarded transport as `jwks_uri` fetches), and must be on the
  client's own host (CIMD) or a `dcr.redirect_hosts` host (DCR).
- CIBA is for configured, confidential clients only. `auth_req_id`s are random (about 256
  bits) and stored hashed; ping notification tokens are stored encrypted. A login hint that
  names nobody, a disabled or not-admitted user, or one with 5 requests waiting gets an
  ordinary-looking `auth_req_id` that never completes, so `/bc-authorize` doesn't reveal who
  has an account and can't flood anyone with requests. The user sees the client and its
  binding message before approving, and per client approving can require a second factor or
  a recent sign-in.

## In-app sign-in

[In-app sign-in](in-app-sign-in.md) (`in_app_sign_in`) is off by default, per client, and only for
configured first-party clients.

- Each step runs the same code as the sign-in page's, so its limits, lockout, captcha policy,
  second factors, ACR levels, required actions, access rules, organizations and audit events are
  the page's. What the app can't show (a captcha, terms) sends it to the browser.
- Every request needs a DPoP proof. The `auth_session` (256 random bits, stored hashed, at most 40
  requests), the code and the tokens are bound to that key. PKCE is required too.
- An `auth_session` can't be used in a browser, nor a browser's sign-in as one. The browser
  fallback carries only the authorization request, never who signed in.
- Passkey answers are taken only from the origins listed for the client. Apple's origin for an app
  is also that of web pages at the RP ID's host.
- Requests a browser sends are refused, and there is no CORS.
- [App attestation](in-app-sign-in.md#app-attestation) (`attestation`) asks the phone's platform to
  vouch for the app: Apple's App Attest or Android's hardware key attestation, or a service of the
  operator's own. Evidence is made for a challenge that works once and for the app's DPoP key, and
  the client attestation it earns lasts an hour. The app doesn't hear why evidence was refused.
- Without it, Gatehouse can't tell a copy of the app from the app. Either way, it teaches people to type passwords into apps:
  [What is and isn't protected](in-app-sign-in.md#what-is-and-isnt-protected).

## Browser

- Consent is required unless the client is first party. The consent page, like every
  state-changing UI call, is protected against CSRF by a per-interaction or per-session
  token sent in a header, and by `Sec-Fetch-Site` and `Origin` checks.
- A login started in one browser can't be finished in another: interactions are bound to a
  browser cookie.
- An SSO session cookie (`gh_session`, HttpOnly, SameSite=Lax, Secure on https) lets people
  skip sign-in for later apps. A new sign-in always starts a new session. On https with the
  issuer at the root of its host, the cookies are named `__Host-gh_session` and
  `__Host-gh_browser`, so a sibling subdomain can't plant one. The language picker's
  cookie (`gh_locale`) holds only a language tag Gatehouse offers, and is set by a
  same-origin call like the other unauthenticated ones.
- One strict Content-Security-Policy covers every page: `script-src 'self'; style-src 'self'`,
  no inline code, `frame-ancestors 'none'`. With a captcha configured, the pages that show
  its widget also allow the provider's script, frame and connection origins, and nothing
  else. Other headers: HSTS on https,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.

## Operations

- Rate limits apply per client IP, per minute, for each group of endpoints.
- An audit log records sign-ins, grants, refreshes, reuse detections and account changes. [Webhooks](observability.md#webhooks) can send it on: signed (HMAC-SHA256, Standard Webhooks), only to configured URLs, without following redirects, and without personal data unless `include_pii` is set.
  It is kept in the database and also written to stderr as JSON.
- Tokens, codes and secrets never appear in logs, and personal data never appears in URLs.
  Email links (verify, reset, invite, email change) carry their token in the URL `#fragment`,
  which browsers never send to servers or put in `Referer`.
- Metrics and traces (OpenTelemetry) hold route patterns, methods, statuses and configured
  names only: never paths, queries, headers, client addresses, user identifiers, statement values
  or error messages ([what is never recorded](observability.md#what-is-never-recorded)).
  A `traceparent` from outside can't make a request recorded: it is sampled by the
  configured ratio.
- Passwords are hashed with Argon2id. A sign-in with an unknown email takes as long as one
  with a wrong password.
- TOTP secrets are encrypted at rest with `secret_key_file`.
- Client metadata documents are fetched only from allowlisted hosts, over https on port 443.
  The fetcher follows no redirects, caps size and time, and refuses non-public IP addresses
  in the dialer, so DNS rebinding can't get around the check.

## Admin console and impersonation

See [Administration](admin.md#admin-console).

- The console at `/admin/` is the same UI bundle under the same Content-Security-Policy,
  with no inline code. It calls the admin API with the session cookie, so every call
  (reads too) carries the session's CSRF token in `X-CSRF-Token` and passes the
  `Sec-Fetch-Site` and `Origin` checks. The CSRF token is handed out only to a same-origin
  request from the UI (the `X-Gatehouse` header, which a cross-site page can't send without
  a preflight).
- Access comes from `admin.console` rules (never `any_user`), checked on every call, so
  removing someone from a rule's group takes effect at their next call. Levels are
  checked by the server, whatever the console shows. Disabled users have no access.
- By default only sessions signed in with a second factor or a passkey get in, and the
  sensitive changes (deleting users, reset links, resetting second factors, role
  assignments, clients, resources, roles, impersonation) also need a recent sign-in.
- Every change is audited with the console user's ID (`"by": "admin:<id>"`); the admin
  token's are `"by": "admin"`.
- The settings page shows the configuration with every secret, token and key hash, private
  key, password and URL password replaced by `[redacted]`.
- Runtime client and resource secrets are generated by Gatehouse (256 bits), shown once,
  and stored only as hashes, like the config file's `secret_hash`. Definitions are checked
  exactly as the config file is. Upstreams aren't runtime-managed because their client
  secrets would have to be stored decryptable.
- Impersonation is off by default and allowed only to console users a separate rule
  names, for at most an hour (15 minutes by default), with a reason. It can't target
  disabled users or (by default) other console users. While it lasts, the account's
  security settings, consent, device and CIBA approvals and the console are refused;
  tokens carry `act` (RFC 8693) naming the admin, have no refresh token and expire with
  the impersonation. Starting, ending and each token are audited and sent to webhooks, and
  the user is emailed. The admin's own session waits in a separate HttpOnly cookie and
  comes back when the impersonation ends.

## SAML

The details are in [SAML](saml.md); in short:

- XML is parsed and verified by `crewjam/saml` and `goxmldsig`: only the element a signature
  covers is read (no signature wrapping), DTDs and entity declarations are refused (no XXE or
  entity expansion), and comments can't split a NameID.
- As an identity provider, an authentication request is fully checked (issuer, destination,
  time, signature, ACS URL compared exactly against the configured ones, one use per ID)
  before anyone signs in, and a bad one never gets a response posted anywhere. NameIDs are
  pairwise and opaque by default. IdP-initiated sign-in is off by default (login CSRF and
  replay risk). Impersonated sessions can't sign in to SAML service providers.
- As a service provider, every response must be signed, for this ACS URL and audience, in
  its validity window, a bearer assertion, the only one in the document, and in response to
  a request the same browser started; each assertion is accepted once. Transient NameIDs and
  emails are never taken as the account ID, and an email is verified only with `trust_email`.
- Metadata is fetched over https only, through the same address guard as other outgoing
  requests (no private addresses), capped at 1 MiB, and can be required to carry a signature
  made with a pinned certificate. The last good copy is kept if a refresh fails.
- Cross-site POSTs (requests to the SSO endpoint, responses to the ACS) carry no
  SameSite=Lax cookies, so they are checked first, kept server-side for a few minutes, and
  continued by a same-site redirect that has the browser's cookies.

## Lockout

Guesses are counted before they are checked, so a burst of parallel requests
can't get past the limit. The lock starts when a request finds the limit already reached,
so every guess that counted was checked, and a right one among them never locks anything.

- After `max_failed_logins` wrong passwords from one network (an IPv4 address or an IPv6
  /64), password sign-in for that account is paused from that network for `lockout`. A
  stranger elsewhere can't lock the owner out.
- Ten times `max_failed_logins` across all networks pauses password sign-in from networks
  the owner hasn't signed in from in the last 90 days, and emails the owner (unless
  `local.notify_user: false`). The owner's
  usual networks, passkeys and linked providers keep working. An account remembers its five
  most recent networks, and a password reset or change forgets them all.
- Second-factor codes have their own budget: `max_failed_logins` for the whole account per
  `lockout`, wherever the guesses come from, known networks included. Whoever is guessing
  already has the password, so when a budget runs out (one network's, or the account's),
  or a day's wrong codes reach the alert level, the owner is emailed to reset it, at most
  once per `lockout` period.
  Right passwords and codes don't count against the budget.
- Guess counts are forgotten after a quiet `lockout` period. Wrong guesses are also counted
  per day (a fixed 24 hours from the first): the first time a day the count reaches ten
  times `max_failed_logins` wrong passwords (or twice `max_failed_logins` wrong codes), the
  owner is emailed, without a lock. `local.notify_user: false` turns off the emails for
  wrong passwords; the one for wrong codes always goes, since whoever enters them has the
  password.
- A paused account answers exactly like a wrong password, so the answer doesn't reveal
  which addresses have accounts.
- Optionally, [`lockout`](configuration.md#account-lockout) locks the whole account after
  `max_failures` wrong passwords and codes within `window`, from anywhere, for `duration`
  (at most 24 hours: never permanently), audits it and emails the owner. A locked account
  answers like a wrong password. The trade-off: anyone who knows an address can keep its
  owner locked out of password sign-in, which the per-network pauses above are designed to
  avoid. It is off by default; a [captcha](configuration.md#captcha) in `after_failures`
  mode is the better defence against automated guessing, since it slows the guesser without
  locking out the owner. The owner's reset link, `gatehouse users unlock ID` and the admin
  API end a lock.
- Optionally, [`passwords.wrong_password.notify_user`](configuration.md#wrong-passwords)
  emails the owner when a wrong password is entered for their account, with the network it
  came from, at most once per `notify_every` (default an hour) per account.
- Behind a proxy, list it in `trusted_proxies`. Otherwise every client looks like the
  proxy, and the per-network pause becomes a pause for everyone.

## Passwords

New passwords follow NIST SP 800-63B rev. 4: at least `passwords.min_length` (10 by
default) and at most `max_length` characters, no composition rules unless configured, and
not on the bundled list of 10,000 common passwords, not built from the account's email,
name, realm or the service's name, and (opt-in) not known from breaches through the Have I
Been Pwned range API, which sees only the first five hex digits of the password's SHA-1.
See [Passwords](configuration.md#passwords).

## Sign-in by email

Emailed codes and links (`local.email_code`, `local.magic_link`) are off by default.

- **No account discovery.** Asking for a code gets the same answer, after the same work,
  for any address, and that answer, like the one to a wrong code, takes at least 300 ms, so
  small differences behind it don't show. An address with no account, or one not yet
  confirmed, gets no mail, as with forgot-password, unless it may sign up (below).
- **Bound to the sign-in.** A code is stored for one sign-in interaction, which is tied to
  the browser that started it. It can't finish any other sign-in. It is kept only as an
  HMAC, works once, expires (`ttl`), and allows 5 guesses. Each guess also counts as a
  failed sign-in for the account lockout and the per-network throttle, and a captcha can
  be required (`captcha.on: [email_code]`). Asking again replaces the code.
- **Links only work in the same browser.** A link opened in another browser, by a mail
  scanner, or by someone the mail was forwarded to signs nobody in and isn't used up; that
  page asks for the code in the original browser. So a phishing page that starts a sign-in
  and has the victim click the link gets nothing: the session would land in the victim's
  browser, not the attacker's. Codes can still be phished by a page that asks the victim
  to type one in, as with any code.
- **Other factors still apply.** An account with TOTP, a passkey or SMS must still use one
  after an emailed code or link.
- **Signing up** (`email_code.signup`, off by default). Someone new who may sign up is sent a
  code too. Until the code comes back, in the browser that asked, there is no account, so
  nobody can claim or hold someone else's address by typing it in. Guesses at sign-up codes
  count against the address: `max_failed_logins` from one network and ten times that from
  everywhere within `lockout`, and `lockout.max_failures` when the account lockout is on
  (counted in memory, or in Redis when configured). What others did with the address before,
  without proving it, doesn't reach its owner: a password sign-up nobody ever used is deleted,
  one in use (`require_verified_email: false`) stays a separate account and can't keep the
  owner from setting a password, and the address of an account an admin disabled can't sign
  up. Only an invitation's account becomes the owner's, since it was made for them.
- **As a second factor** (`email_code.second_factor`) an emailed code is weaker than TOTP
  or a passkey: whoever controls the mailbox, which is also where password resets go, has
  both factors. It is only offered as an alternative when another factor is enrolled, or
  when a policy needs a second step.

## Sign in with Apple

Apple returns the name and email only with `response_mode=form_post`: a page at Apple posts the
answer to `<issuer>/callback/<id>`. Gatehouse's cookies are `SameSite=Lax`, so that cross-site
POST doesn't carry the browser cookie that ties a sign-in to the browser that started it. The
options were:

| Option | Why (not) |
|---|---|
| `SameSite=None` on the browser cookie | Every cross-site request to Gatehouse would carry it, for all sign-ins, to serve one provider. |
| A second, short-lived `SameSite=None` cookie for Apple | Contained, but one more credential open to cross-site requests, of a kind browsers keep restricting. |
| A page that posts the answer again from Gatehouse's origin | Needs a script, and puts the code into a document. |
| **Keep the answer, act on it after a same-site GET** | Chosen. No cookie changes, and it is how SAML responses are received already. |

So the POST does nothing but look up the sign-in its `state` names, keep the answer (the code
encrypted) and redirect to `<issuer>/callback/<id>/continue` with a random token that works once,
for five minutes. That GET is a top-level navigation, which carries `Lax` cookies. Only there,
if the browser is the one that started the sign-in, is the code redeemed:

- **Login CSRF**: someone else's answer, posted from a victim's browser or handed over as a
  `continue` link, fails the browser check, and the victim is signed in to nothing.
- **State** is random, stored hashed and names one sign-in; an answer without it is dropped.
- **Code injection**: the ID token's `nonce` must be this sign-in's, and redeeming a code takes a
  client secret signed with your key. Apple documents no PKCE, so none is sent.
- The posted `user` field isn't signed. Only the name is read from it, as a display name; the
  address comes from the ID token, whose signature, issuer, audience and expiry are checked.

## Step-up

[ACR levels](configuration.md#acr-levels-and-step-up) let apps and APIs require a second
factor for some sign-ins. A step-up asks only for the missing factor, bound to the same
browser and sign-in as any second step, with the same throttles and lockout. It makes a new
session (no fixation) whose `amr` and `acr` say what was used. Gatehouse has no "remember
this device": a cookie that skips the second factor would make `acr` claim a factor that
wasn't used, and anyone who copied it would pass.

## Text messages

SMS codes (`sms`) are off by default. NIST SP 800-63B lists them as a restricted
authenticator: a number can be taken over by a SIM swap or a port-out, and messages can be
intercepted. Offer them where people have nothing better, and steer them to an
authenticator app or a passkey.

- **Toll fraud.** Attackers trigger messages to premium numbers they are paid for. So
  `allowed_prefixes` is required (there is no "send anywhere"), `blocked_prefixes` can carve
  out ranges, and messages are capped per number (hour and day), per account (day), per
  network (hour) and per realm (`daily_cap`), shared through Redis when it is set up.
  Refused messages are audited (`sms_dropped`) and count against nothing. Only a signed-in
  account with a recent sign-in, or a sign-in that already passed its password, can cause a
  message.
- **Codes** are bound to what they're for (one sign-in, or one account's number change),
  kept as an HMAC, expire after `code_ttl`, work once and allow 5 guesses. Guesses also count
  toward the account's second-factor throttle and lockout.
- **Numbers** must be E.164 and are saved only after their code comes back. Logs and audit
  events show them masked.
- Provider credentials come from files or the environment (`auth_token_file`,
  `secret_file`, `${VAR}`), and the webhook body is signed.

## Captchas

Optional Cloudflare Turnstile or Google reCAPTCHA (v2 or v3) in front of sign-up, password
sign-in, reset requests, device codes and email codes, always or only after failures. The secret key
stays on the server; every token is verified with the provider (success, hostname, action,
the sign-in it was solved for, age, v3 score), accepted once, and verification fails closed.
The CSP of the pages with a widget allows exactly the provider's origins. See
[Captcha](configuration.md#captcha).

## Rate limits

Sign-in and registration rate limits apply per network. IPv6 clients also share limits
with their allocation: a /56 gets four times `rate_limits.login`, a /48 sixteen times. So
many addresses from one allocation don't multiply the allowance, and clients elsewhere
aren't affected. IPv4 addresses are limited one by one, because neighbouring IPv4 addresses
often belong to strangers (carrier NAT, campuses, cloud regions). IPv4-mapped and NAT64
(`64:ff9b::/96`) addresses count as the IPv4 address they carry.

## Password hashing

Password hashing runs at most four at a time, and one network can hold at most two of the
slots. Loopback is exempt from the per-network cap, since it is a local proxy or the CLI. A
request waits up to 3 seconds for a slot, and only once its body has been read. After that
it gets `429 rate_limited`. The slot is taken before a guess is counted, so a busy answer
never counts as a wrong password.

## Email limits

- Email is limited per address and kind, an hour at a time: 10 reset links, 10 confirmation
  and invite links, 10 warnings (locks, alerts), 10 change notices (password, email or
  sign-in methods changed) and 2 unsolicited notices ("you already have an account"). So
  mail someone else can cause never uses up the owner's change notices, and every reset
  mail counted was a working link sent to the owner. A link is made only once its mail is
  allowed, so a refused request never replaces a link already sent.
  Mail a request causes (all but warnings and change notices) is also limited to 20 an hour per
  network, whatever the recipients. Mail refused by one limit counts against none. Dropped
  mail is logged and audited (`mail_dropped`). With several instances, these limits are
  per instance unless [Redis](configuration.md#redis) is set up.
- Queued mail waits in the database encrypted with `secret.key` and bound to its recipient,
  because it holds working links. It is deleted once sent or given up.
- That per-network budget is shared by everyone behind one address: an office or carrier
  NAT, or the whole deployment when its proxy is missing from `trusted_proxies`. Someone
  on the same address can use it up for an hour.

## Directories

- **LDAP** connections are TLS (`ldaps://`, or StartTLS on `ldap://`, TLS 1.2 or later with
  certificates checked); plain LDAP only to a loopback address with `insecure`. Referrals
  are not followed.
- The typed username is escaped into the search filter (RFC 4515) and must match exactly
  one entry. An empty password is never sent as a bind, since an empty simple bind is
  anonymous and succeeds. The password is checked by a bind on a fresh connection, not the
  service account's.
- Accounts are linked by the entry's stable ID (`objectGUID`, `entryUUID`...), never its
  DN, username or email, which are renamed and reused.
- A first sign-in has no Gatehouse account to lock out: rely on the directory's lockout
  policy as well as Gatehouse's rate limits and captcha.
- A sync that finds no users changes nothing, so a wrong base DN can't disable everyone.
- **SCIM** tokens are stored as SHA-256 hashes and compared in constant time. Wrong
  tokens are rate limited and audited (`scim_auth_failed`, at most once a minute per
  network). SCIM never adopts an existing account (a matching email, `userName` or
  upstream subject is `409`), and sees only the accounts and groups it provisioned. It
  takes no passwords and can't grant roles; groups it creates never take a configured
  group's name. Provisioned accounts can't get a Gatehouse password, or (with
  `link_upstream`) email codes, unless `scim.local_passwords` is on, so they can't get
  around the provider's sign-in policy.

## Reporting a vulnerability

Please report security issues privately through GitHub's [private vulnerability reporting](https://github.com/Imposter/gatehouse/security/advisories/new), not in a public issue.
