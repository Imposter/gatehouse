# Accounts

[← Back to the README](../README.md)

A user is identified by a stable, random Gatehouse user ID, which becomes `sub` in tokens.
Each user can have several ways to sign in: linked upstream identities, a password and
passkeys.

## Creating accounts

- **Sign-up** (`local.signup: domains` or `open`) creates a password account. When [email](configuration.md#email) is
  configured, a verification email goes out. If the address already has an account, the
  owner gets an email instead, so sign-up doesn't reveal which addresses have accounts.
- **Sign-up without a password** (`local.email_code.signup`, off by default): someone new
  enters an address, types in the code sent to it, and has an account with a confirmed address.
  See [Configuration](configuration.md#sign-up-without-a-password) and
  [below](#accounts-without-a-password).
- **Invites.** `gatehouse users invite EMAIL [NAME]`, or
  `POST /admin/api/v1/users {"email": ..., "name": ...}`, creates the account and returns a
  one-time set-password link, which is also emailed when email is set up. Opening the link and
  choosing a password verifies the email.
- **Forgot password** emails a reset link that works once, for `reset_ttl` (an hour by
  default). A reset signs out every session, revokes every app's grant, spends sign-in
  codes not yet redeemed and forgets remembered consents. If the address had never been
  confirmed, the reset also removes passkeys, authenticator apps and linked providers, since
  they may belong to someone else.
- **Confirming an email link** takes a click on the page by the account that asked.
  A new account's address takes its password. An email change takes the signed-in session
  or the password, and the page names the account that gets the new address. Opening the
  link alone, as a mail scanner does, confirms nothing, and the owner of an address can't
  be tricked into confirming it for a stranger's account.
- **Passkeys, authenticator apps and linked providers** can be added only once the
  account's address is confirmed (the account page can resend the confirmation email).
  Without email no address can be confirmed, so the rule doesn't apply. Adding one emails
  the user.
- An account without a password (a provider sign-in) confirms an email-change link with its
  signed-in session, since the page names the account. For a confirmation link it signs in
  from the link first: a session already in the browser could have been put there by
  someone else. That sign-in asks the provider for a fresh sign-in too (`prompt=login`,
  `max_age=0`); if the provider's `auth_time` shows it didn't sign the person in within the
  last 10 minutes, the sign-in confirms nothing. Back on the page, which names the account
  by what its providers vouch for (each provider and the address it verified), the person
  confirms with a click.
- **Changing the password** signs out other devices and does what a reset does to apps:
  grants revoked, pending codes spent, consents forgotten. Apps ask the user to sign in
  again. A sign-in that got past the old password and waits for its second step ends too.
- When `require_verified_email` is on, password sign-ups that were never usable are
  removed: never confirmed, never signed in, nothing attached (no session, grant, passkey
  or linked provider), and no invite still valid. Another link keeps it only while new (an
  hour, for someone confirming late), and never past 30 days beyond that age, because links
  can be asked for again and again. Removal happens a day after `max(link_ttl, invite_ttl)`,
  so a pending invite is never removed.
- **Without email** (SMTP, SendGrid or Twilio Email), admins hand out links. `gatehouse users reset-link ID` (or
  `POST /admin/api/v1/users/{id}/reset-link`) returns a one-time set-password link.

- **Passwords** must meet the [password policy](configuration.md#passwords): long enough,
  not common, not built from the account's email or name and, if the breach check is on,
  not known from data breaches. The pages that set a password show the policy.
- **Locked accounts** ([`lockout`](configuration.md#account-lockout), off by default): after
  too many wrong passwords and codes the owner gets an email; password sign-in waits until
  the lock ends, the owner resets the password, or an admin runs
  `gatehouse users unlock ID`.
- **Wrong-password emails** ([`passwords.wrong_password.notify_user`](configuration.md#wrong-passwords),
  off by default): the owner is emailed when a wrong password is entered for their account,
  at most once an hour.

Lockout, captchas, rate limits and email limits are described in [Security](security.md).

Put `--config` before positional arguments
(`gatehouse users invite --config gatehouse.yaml a@example.com Alice`), or set
`GATEHOUSE_CONFIG`.

## Accounts without a password

An account made with an emailed code, or by a provider, has no password. With
`local.email_code` or `local.magic_link` on, an emailed code signs in to any account with a
confirmed address, so:

- "Confirm it's you" before a sensitive change takes a new code.
- An authenticator app, a passkey or a phone number can be added, and is then the second step
  after the code.
- A password can be set on the account page at any time (it needs a recent sign-in), and
  removed again. "Forgot password" sends a link that sets the first one.
- The emailed code counts as a way to sign in: a password, a passkey or a linked provider
  can be removed when it is the only other one. It doesn't count while emailed codes are off,
  while the address isn't confirmed, or for an account that must sign in through its
  [provisioning provider](directory.md#scim-20-provisioning). If you turn emailed codes off
  later, accounts that have nothing else need an admin's `reset-link`.

## Multi-factor authentication

- **TOTP** works with any authenticator app. Each code works once. Setting it up shows a
  QR code and issues 10 recovery codes, each usable once, which can be regenerated.
- **Passkeys** sign in on their own, without a username (discoverable credentials), or act
  as the second factor after a password.
- MFA applies to **password** and **emailed code** sign-ins. If a user has TOTP or a passkey,
  the password or code is followed by a second step.
- **Email codes and links** (`local.email_code`, `local.magic_link`) sign in without a
  password. An account with TOTP or a passkey still takes the second step after them.
- **Text messages** (`sms`, off by default): a phone number confirmed on the account page
  becomes a second factor. It is weaker than TOTP or a passkey; see
  [Security](security.md#text-messages).
- **Upstream** sign-ins rely on the provider's own MFA.

## Required actions

After signing in, and before going back to the app, people may be asked to do a few
things on one page (`/ui/actions`). Each is done with the account page's own controls:

| Action | Asked when | Done when |
|---|---|---|
| `verify_email` | an admin sets it (needs email) | the address is confirmed |
| `update_password` | an admin sets it | the password is changed or reset |
| `configure_totp` | an admin sets it | an authenticator app is set up |
| `configure_mfa` | an admin sets it, or [`mfa.required_for`](configuration.md#mfa-policy-and-terms) names the user | a second factor (authenticator app, passkey, or phone with SMS) is set up |
| `update_profile` | an admin sets it, or an attribute with `required_at_signup` is missing | the profile or attributes are saved, and none required is missing |
| `accept_terms` | [`terms`](configuration.md#mfa-policy-and-terms) is required and the user hasn't accepted its current version | the current version is accepted |

- Admins set actions with `PUT /admin/api/v1/users/{id}/required-actions` or
  `gatehouse users require ID ACTION...`.
- They are asked for on authorization requests and device approvals. With `prompt=none`
  the app gets `interaction_required`. Setting up a factor needs a recent sign-in, so an
  older session signs in again first.
- `mfa.required_for` only applies to accounts that can set up a factor here: ones that sign in
  with a password or an emailed code, or any account when passkeys or SMS are on. Accounts that only sign in through
  a provider rely on its MFA.
- Accepting terms stores the version and time on the user, and is audited
  (`terms_accepted`). Changing `terms.version` asks everyone again at their next sign-in.
- The account page and CIBA approvals don't ask for actions: they aren't a return to an app.

## Upstream identities

A provider sign-in is identified by the upstream ID and the provider's account ID (`sub`
for OpenID Connect, the mapped `claims.sub` for a plain OAuth 2.0 provider such as GitHub's
numeric user ID), never by email. Deleting an account that signs in with Apple also revokes its
tokens [at Apple](configuration.md#sign-in-with-apple). A new provider identity makes a new account: an email
address shared with an existing account doesn't link them; people add a provider to their
account from the account page. Only a verified provider email is stored (see
[Upstreams](configuration.md#upstreams)).

## The account page

The account page (`<issuer>/account`) lets people manage:

- Their profile name, and their language for the pages and emails
  ([Localization](localization.md)). The `profile` scope shares it with apps as `locale`.
- Their email. With mail sending set up, a change takes effect once the new address is confirmed, and the
  old address gets a notice. Without it, the address changes at once but stays unverified.
- Their password: set, change (needs the current one) or remove.
- TOTP and recovery codes.
- Their phone number, when `sms` is configured: added once the texted code is typed back.
- Passkeys.
- Linked sign-ins. People can link another provider and unlink one. The last way to sign
  in can't be removed. Provider accounts are **never merged automatically by email**.
  Signing in with a new provider creates a new user, unless it was linked from the account
  page.
- Their [custom attributes](configuration.md#custom-user-attributes) marked
  `user_editable` (sign-up asks for those marked `required_at_signup`).
- Their [organizations](organizations.md): invitations to accept or decline, leaving one,
  and for owners and admins its members and invitations.
- Their sessions, including signing out other devices.
- Connected apps, which are grants and can be revoked.
- Account deletion, by typing `delete` or their email, when `allow_delete` is on.

Sensitive changes need a sign-in within `account.reauth_window`. Otherwise the page asks the
person to sign in again (`/account?reauth=1`). These include the email, removing the
password, TOTP, recovery codes, passkeys, linking and unlinking, and deletion. Changing a
password asks for the current one instead.

## Sign-in methods in tokens (`amr`)

ID tokens and access tokens carry RFC 8176 method references. Tokens from a refresh keep the
`amr` of the sign-in that made the grant:

| Sign-in | `amr` |
|---|---|
| upstream provider | `fed` |
| password | `pwd` |
| password + TOTP | `pwd otp mfa` |
| password + recovery code | `pwd mfa` |
| password + passkey | `pwd hwk mfa` |
| passkey alone | `hwk user mfa` |
| emailed code | `otp email` |
| emailed link | `email` |
| emailed code + TOTP | `otp email mfa` |
| password + emailed code (second factor) | `pwd otp email mfa` |
| password + text message code | `pwd sms mfa` |
