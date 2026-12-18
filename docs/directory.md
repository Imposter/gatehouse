# Directories: LDAP, Active Directory and SCIM

Gatehouse can use a company directory in two ways, per realm and both off unless configured:

- **[LDAP and Active Directory](#ldap-and-active-directory)**: users sign in with their
  directory username and password, checked by a bind. Their groups and attributes come from
  the directory, and an optional sync disables the accounts whose entries are gone.
- **[SCIM 2.0](#scim-20-provisioning)**: an identity provider (Entra ID, Okta, OneLogin,
  JumpCloud...) pushes users and groups to Gatehouse. They are created, changed, disabled
  and deleted as the provider says.

## LDAP and Active Directory

```yaml
ldap:
  - id: corp                       # lowercase letters, digits, - and _; not an upstream's
    name: Corp directory           # shown on the account page; default: the id
    preset: active_directory       # active_directory | openldap | freeipa: fills in what's not set
    url: ldaps://dc1.corp.example.com      # or ldap://...: StartTLS, always
    # ca_file: certs/corp-ca.pem   # the directory's CA (default: the system's)
    # server_name: dc1.corp.example.com    # the certificate's name, when the URL is an address
    bind_dn: CN=gatehouse,OU=Service Accounts,DC=corp,DC=example,DC=com
    bind_password_file: secrets/ldap-bind  # or bind_password: ${LDAP_BIND_PASSWORD}
    users:
      base_dn: OU=People,DC=corp,DC=example,DC=com
      # scope: sub                 # sub (default) | one
      # filter: (&(objectCategory=person)(objectClass=user))   # which entries are users
      # username_attributes: [sAMAccountName, userPrincipalName]   # what people may type
    attributes:
      # id: objectGUID             # never reassigned: objectGUID, entryUUID, ipaUniqueID, nsUniqueId
      # email: mail
      # name: displayName
      custom: {department: department}      # Gatehouse attribute -> directory attribute
    groups:
      # member_of: memberOf        # the user attribute with their groups' DNs
      map:                         # directory group DN -> Gatehouse group
        "CN=Gatehouse Admins,OU=Groups,DC=corp,DC=example,DC=com": admins
        "CN=Engineering,OU=Groups,DC=corp,DC=example,DC=com": engineering
    trust_email: true              # the directory's mail is verified (default false)
    sync:
      interval: 1h                 # off unless set; at least 5m
      # disable_missing: true      # disable accounts whose entry is gone (default true)
      # page_size: 500
    # pool_size: 4                 # connections for searches
    # timeout: 5s
```

| Key | |
|---|---|
| `id` | Names the directory: the sign-in `method` in metrics, the session's upstream, and the identity's provider. Unique among `ldap` and `upstreams`; `local`, `passkey`, `email` and `scim` are reserved. |
| `preset` | `active_directory` (filter `(&(objectCategory=person)(objectClass=user))`, usernames `sAMAccountName` and `userPrincipalName`, ID `objectGUID`, name `displayName`, groups `memberOf`), `openldap` (`inetOrgPerson`, `uid`, `entryUUID`, `cn`) or `freeipa` (`person`, `uid`, `ipaUniqueID`, `displayName`, `memberOf`). Any key set alongside wins. |
| `url` | `ldaps://host[:port]` (TLS from the start, port 636) or `ldap://host[:port]` (port 389, upgraded with StartTLS before anything is sent). TLS 1.2 or later, certificates always checked. |
| `insecure` | `true` allows plain `ldap://` without StartTLS, to a loopback address only (a directory on the same host or in tests). |
| `bind_dn`, `bind_password(_file)` | The service account Gatehouse searches with. Without them it searches anonymously. It only needs to read the user (and group) entries. |
| `users.base_dn`, `users.scope`, `users.filter` | Where users are. The filter and base DN are checked when the config loads. |
| `users.username_attributes` | The attributes a typed username may match (any of them). Default `[uid]`. |
| `attributes.id` | Required (a preset sets it). The entry's stable identifier, which links the entry to the Gatehouse account. Never `dn`, `mail`, `uid`, `cn`, `sAMAccountName` or `userPrincipalName`: those are renamed and reused. |
| `attributes.email`, `attributes.name` | Default `mail` and `cn`. |
| `attributes.custom` | [Custom attributes](configuration.md#custom-user-attributes) from entry attributes. Each must be configured under `attributes:`. A `string_list` gets every value. |
| `groups.member_of` | The user attribute listing their groups (`memberOf`). |
| `groups.base_dn`, `groups.filter`, `groups.member_attribute`, `groups.member_uid` | Or a group search: the groups under `base_dn` matching `filter` whose `member_attribute` (`member`, `uniqueMember`) holds the user's DN, or with `member_uid` (e.g. `uid`) that user attribute's value (`memberUid`). |
| `groups.map` | Directory group DN (compared case-insensitively) to Gatehouse group name. The groups are database groups, created when missing; they can't be [configured groups](configuration.md#groups). |
| `trust_email` | The directory's email addresses are verified. Default `false`: they are stored unverified. |
| `sync.interval` | Run a sync this often. |
| `sync.disable_missing` | Default `true`. |
| `pool_size`, `timeout` | Default 4 and `5s`. |

### Signing in

With a directory configured, the login page's password form asks for a **username**
(anything in `users.username_attributes`, or an email address if `mail` is one of them).
Gatehouse:

1. searches for the entry with the service account. The typed username is escaped
   (RFC 4515), so `*`, `(` or `\` are matched as text, never as filter syntax. No entry, or
   more than one, is "wrong username or password".
2. binds as the entry's DN with the typed password, on a fresh connection. An empty
   password is refused before it reaches the directory (an empty bind is anonymous and
   would succeed).
3. finds or creates the Gatehouse account linked to the entry's ID, as for any
   [upstream](accounts.md), sets its email and name, its mapped groups and attributes, and
   continues the sign-in (MFA, terms, consent) as a password sign-in (`amr` `pwd`).

Several directories are tried in turn, then local accounts if they are on: the first
directory with an entry for the username answers for it, and a local account with the same
address doesn't shadow it. A directory whose search fails is skipped (and logged); if the
entry is found but the bind can't be made, the answer is `503 temporarily_unavailable`
rather than "wrong password". Referrals are not followed.

A directory account's password belongs to the directory: the account page offers no
password change, and password resets and admin reset links answer `409 directory_account`.
Second factors and passkeys can still be added. A directory identity can't be unlinked.

**Throttling.** Wrong passwords for an existing account count towards Gatehouse's
[lockout](security.md#lockout), and every attempt towards `rate_limits.login` and the
[captcha](configuration.md#captcha). A username that has never signed in has no Gatehouse
account to lock: keep the directory's own lockout policy on (Active Directory's account
lockout threshold), which applies to Gatehouse's binds like any other.

Groups: only the mapped groups follow the directory. Added to a mapped group in the
directory, a user is added to its Gatehouse group at their next sign-in or sync, and
removed likewise. Groups that aren't mapped (added by an admin or SCIM) are left alone.

### Sync

With `sync.interval`, Gatehouse searches the whole user base (paged) every interval:

- accounts linked to an entry are updated (email, name, groups, attributes);
- accounts whose entry is **disabled** in the directory (Active Directory's
  `userAccountControl` bit 2, FreeIPA and 389's `nsAccountLock`) are disabled;
- with `disable_missing` (the default), accounts whose entry is gone, or no longer matches
  `users.filter`, are disabled;
- accounts the sync disabled are enabled again when their entry is back. An account an
  admin disabled stays disabled.

The sync never creates accounts: an account is made at the first sign-in. If the search
returns no users at all while accounts are linked to the directory, the sync changes nothing
and fails (a wrong base DN or a permissions change must not disable everyone).

One instance runs each sync: the run is claimed in the database for up to 30 minutes, so
several instances don't run it twice. Each run is audited as `directory_synced` (with its
counts) or `directory_sync_failed`, sent to [webhooks](observability.md#event-types) as
`directory.synced` and `directory.sync_failed`.

The admin API shows each directory and its last sync, and runs one now:

| Method and path | Level | |
|---|---|---|
| `GET /admin/api/v1/directories` | V | Each directory: its `id`, `name`, URL, whether it syncs, and the last sync's time, result and error. |
| `POST /admin/api/v1/directories/{id}/sync` | O | Run the sync now and wait for it: `200` with its counts, `409 running` if a sync is under way, `502 sync_failed` with the reason. |

### Active Directory notes

- Use `ldaps://` (636) or `ldap://` with StartTLS: AD refuses simple binds without TLS on
  current versions anyway.
- `objectGUID` is binary. Gatehouse stores it in its usual text form
  (`3f2504e0-4f89-11d3-9a0c-0305e82c3301`).
- `userPrincipalName` can be typed as the username with the `active_directory` preset;
  `DOMAIN\user` can't.
- Nested groups aren't expanded: `memberOf` lists the groups a user is a direct member of.
  Map those groups.

## SCIM 2.0 provisioning

Gatehouse is a SCIM 2.0 service provider ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643),
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) at **`<issuer>/scim/v2`**: in a realm,
`https://auth.example.com/realms/acme/scim/v2`.

```yaml
scim:
  clients:
    - id: entra                    # names the client in audit events and metrics
      token_hash: sha256:...       # from `gatehouse secret`; or token_file: secrets/scim-entra
  # delete: disable                # disable (default) | delete
  # trust_email: true              # provisioned emails are verified (default false)
  # link_upstream: entra-oidc      # the externalId is the subject at this upstream
  # max_results: 200               # the largest page, 1 to 1000
  # local_passwords: false         # provisioned accounts may have a Gatehouse password
  attributes:                      # Gatehouse attribute -> SCIM attribute
    department: urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department
    employee_id: urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber
    job_title: title
```

| Key | |
|---|---|
| `clients` | Each provider that provisions: an `id` and a bearer token's hash (`token_hash`, or `token_file` holding the token itself). Several tokens let you rotate one, or provision from two providers. |
| `delete` | What `DELETE /Users/{id}` does. `disable` (default): the account is disabled and SCIM forgets it (it is no longer listed, and its SCIM groups lose it), keeping its history. `delete`: the account is deleted, as by the admin API. |
| `trust_email` | Provisioned email addresses are verified. Set it when the provider only sends addresses it owns. |
| `link_upstream` | An [upstream](configuration.md#upstreams) ID. A user created with an `externalId` gets an identity at that upstream with the `externalId` as its subject, so signing in there reaches the provisioned account. |
| `attributes` | [Custom attributes](configuration.md#custom-user-attributes) from SCIM attributes: `title`, `userType`, `preferredLanguage`, `locale`, `timezone`, `nickName`, `profileUrl`, and the enterprise extension's `employeeNumber`, `costCenter`, `organization`, `division`, `department` and `manager` (its `value`), written with the extension's URN. |
| `max_results` | Default 200. |
| `local_passwords` | Default `false`: provisioned accounts can't have a Gatehouse password (see [signing in](#how-provisioned-users-sign-in)). `true` lets them set one like any account. |
| `rate_limits.scim` | Requests per minute per IP. Default 600. |

Create a token with `gatehouse secret`, put its hash in the config and the token in the
provider. In **Entra ID**: Enterprise application, Provisioning, Automatic; Tenant URL
`<issuer>/scim/v2`, Secret Token the token. In **Okta**: the app's Provisioning, SCIM
connector base URL `<issuer>/scim/v2`, unique identifier field `userName`, authentication
mode HTTP Header (Bearer).

### What a provisioned user is

A SCIM user is a Gatehouse account:

| SCIM | Gatehouse |
|---|---|
| `id` | The account's ID (the `sub` of its tokens). |
| `userName` | Unique in the realm, case-insensitively. |
| `externalId` | Kept, as the provider sent it. |
| `emails` | The primary address (else a `work` one, else the first) is the account's email; with none, `userName` if it is an address. |
| `displayName` | The name; else `name.formatted`; else `name.givenName name.familyName`. |
| `name.givenName`, `name.familyName` | Kept, and returned. |
| `active` | `false` disables the account: its sessions and tokens stop working, as when an admin disables it. `true` enables it. |
| `groups` | Read-only: the SCIM groups the user is in. |
| `scim.attributes` | Custom attributes. A PUT without one, or a PATCH removing it, removes the attribute. |
| `password` | Ignored. Gatehouse takes no passwords from SCIM. |

Other attributes (phone numbers, addresses, photos, roles...) are accepted and not kept.

The profile of a provisioned user is locked: the user can't change their email or name on
the account page; the provider does.

### How provisioned users sign in

The provider decides who exists, and normally how they sign in: through `link_upstream`,
the same provider over OpenID Connect, where its sign-in policy (MFA, conditional access,
blocked sign-ins) applies. A Gatehouse password would get around that policy, so unless
`scim.local_passwords` is `true`:

- the account page offers no password, and setting one answers `409 provisioned_account`;
  so do reset links (an admin's `reset-link` too), and the "update password" required
  action is skipped;
- "forgot password" sends nothing for the account, with the usual answer, so it doesn't
  tell which addresses are provisioned;
- a password the account already has (set while `local_passwords` was on) no longer signs
  in: the right password answers `403 provisioned_account`, a wrong one the usual
  `invalid_credentials`.

**Email codes and sign-in links** (`local.email_code`, `local.magic_link`) follow the same
rule when the account has a provider to sign in with: with `link_upstream` set and
`local_passwords` off, a provisioned account gets no code (the answer is the one for any
address), since a code would get around the provider's policy just as a password would.
Without `link_upstream`, the provider only provisions and isn't a sign-in method, so email
codes are how provisioned users sign in, and they work. Passkeys and second factors a user
adds after signing in through the provider keep working: adding them needed that sign-in.

Turning `local_passwords` on lets provisioned accounts set, reset and use a password like
any account. An account that SCIM deleted (`delete: disable`) is no longer provisioned and
follows the realm's usual rules if an admin enables it again.

**Existing accounts are never adopted.** A user whose email address, `userName` or
`externalId` subject another account already has is refused with `409 uniqueness`: a
provider could otherwise take over any account by provisioning its address. Link such
accounts by hand (delete or rename the old one) or start provisioning before people sign up.
With `delete: disable`, a deleted user's account keeps its email address, so provisioning
the same person again is refused until an admin deletes the old account.

SCIM only sees what SCIM created: other accounts are not listed, and their IDs answer `404`.
All SCIM clients of a realm share the provisioned users and groups.

### Groups

A SCIM group is a Gatehouse database group: its members get it in the `groups` claim and in
access rules like any group. Its Gatehouse name is made from `displayName` (letters, digits,
`_`, `.` and `-`, the rest as `-`; `Sales & Marketing` becomes `Sales-Marketing`), with `-2`,
`-3`... when taken, never a [configured group's](configuration.md#groups). Renaming the SCIM
group changes its `displayName` (the description), not its Gatehouse name. Members must be
SCIM users. Deleting the SCIM group deletes the Gatehouse group.

### Supported requests

| Endpoint | |
|---|---|
| `GET /ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | Discovery. Patch and filtering are supported; bulk, sorting, ETags and password change aren't. |
| `GET /Users`, `GET /Groups` | `filter`, `startIndex` (1-based), `count` (at most `max_results`), and for groups `excludedAttributes=members`. |
| `POST /Users`, `POST /Groups` | Create. `201` with `Location`. |
| `GET`, `PUT`, `PATCH`, `DELETE /Users/{id}`, `/Groups/{id}` | `PUT` replaces the resource; `DELETE` answers `204`. |

**Filters**: `eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`, `le`, `pr`, `and`, `or`, `not`,
parentheses and value paths (`emails[type eq "work" and value co "@example.com"]`), on
`id`, `userName`, `externalId`, `displayName`, `name.*`, `emails`, `active`, the mapped
attributes and `meta.created`/`meta.lastModified` for users, and `id`, `displayName`,
`externalId` and `members` for groups. `userName`, `displayName` and emails compare
case-insensitively, IDs and `externalId` exactly. Filters are evaluated over the realm's
provisioned resources in memory, which suits the tens of thousands of users a realm
provisions; a filter is at most 2048 characters.

**PATCH** takes `add`, `replace` and `remove` in any case, and the forms Entra ID and Okta
send:

- a `path` (`displayName`, `name.givenName`, `emails[type eq "work"].value`, an enterprise
  attribute by its URN, `members`), or none with an object of attributes as the value
  (`{"op": "replace", "value": {"active": false}}`);
- booleans as strings (`"value": "False"`);
- `members` added or removed as a list of `{"value": id}`, or removed with
  `members[value eq "id"]`; `remove` of `members` without a value removes them all;
- the enterprise `manager` as a bare ID.

A path Gatehouse doesn't keep is accepted and ignored, as at a create; a path a group
doesn't have is `400 invalidPath`.

**Errors** are SCIM errors (`urn:ietf:params:scim:api:messages:2.0:Error`, with `status` and
`scimType`): `400 invalidFilter`, `invalidSyntax`, `invalidValue`, `invalidPath`,
`noTarget` or `mutability`; `401` for a missing or wrong token (with `WWW-Authenticate:
Bearer`); `404`; `409 uniqueness`; `413` over 1 MiB; `415` for a body that isn't
`application/scim+json` or `application/json`.

### Audit, webhooks and metrics

Every change is audited with `"by": "scim"` and the client's ID (`scim_client`), as the
events an admin's change makes: `user_created`, `profile_updated`, `user_disabled`,
`user_enabled`, `account_deleted`, `group_created`, `group_updated`, `group_deleted`,
`group_member_added` and `group_member_removed`, so [webhooks](observability.md#event-types)
get them as `user.created`, `group.member_added` and so on. A wrong token is audited as
`scim_auth_failed` (`security.scim_auth_failed`), at most once a minute per network.

`gatehouse_scim_requests_total{realm, client, resource, method, status}` counts requests
(`client` is `none` without a valid token). `GET /admin/api/v1/scim` (level V) shows the
endpoint, the delete mode and each client with how many users and groups it created; never
the tokens.
