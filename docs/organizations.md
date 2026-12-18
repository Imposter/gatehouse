# Organizations

[← Back to the README](../README.md)

Organizations are business customers within a [realm](configuration.md#realms) (B2B). An
organization has:

- a **name** and a **slug** (`[a-z0-9][a-z0-9-]*`, unique in the realm);
- **email domains** (optional, each belongs to one organization), used for home realm
  discovery;
- an **upstream** (optional): the provider its members sign in with;
- **members**, each with one base role (`owner`, `admin` or `member`) and any number of
  custom roles from `organizations.roles`;
- **invitations** to email addresses.

They are off until the config turns them on:

```yaml
organizations:
  enabled: true
  roles: [billing, support]       # custom roles; owner, admin and member always exist
```

Realms and organizations solve different problems. A realm is a separate issuer with its
own users, clients and keys. Organizations share a realm's users and clients: one person
can belong to several, and one app serves all of them.

## Managing organizations

Realm admins use the [admin API](admin.md#organizations) or the CLI:

```
gatehouse orgs create acme "Acme Inc" --domains acme.example --upstream acme-okta
gatehouse orgs add-member acme USER_ID --role owner
gatehouse orgs invite acme pat@acme.example --role member --roles billing
gatehouse orgs show acme
```

An organization's owners and admins manage it themselves on the account page, in the
**Organizations** section:

| | Owner | Admin | Member |
|---|---|---|---|
| See the members and invitations | ✓ | ✓ | |
| Invite members and admins | ✓ | ✓ | |
| Invite owners, change or remove an owner | ✓ | | |
| Change other members' roles, remove them | ✓ | ✓ | |
| Leave | ✓ | ✓ | ✓ |

People who aren't members get `404` for an organization's panel, so they can't tell it
exists. An organization keeps at least one owner while it has members: the last owner can't
be demoted or leave (`409 last_owner`) until someone else is an owner. Every change is in
the audit log (`org_created`, `org_member_set`, `org_member_removed`, `org_invited`,
`org_invitation_accepted`, `org_invitation_declined`, `org_invitation_revoked`, ...).

## Invitations

An invitation is for an email address, with the roles the invitee gets. When [email](configuration.md#email) is
configured, Gatehouse emails the address a link to the account page (in the realm's
default language). The invitation carries no secret: the invitee signs in, or signs up,
**with that address verified**, and accepts or declines it on the account page.
Invitations expire after `local.invite_ttl` (default 7 days). Inviting the same address to
the same organization again replaces the earlier invitation; an existing member who
accepts gains the invitation's custom roles.

Invitations from the account page count against the [email limits](security.md#email-limits); those
from the admin API and the CLI don't.

## Signing in to an organization

A client opts in with `organization`:

```yaml
clients:
  - client_id: dashboard
    # ...
    organization: required     # every sign-in is for one of the user's organizations
  - client_id: wiki
    # ...
    organization: optional     # a sign-in is for an organization when it asks for the organization scope
```

Which organization a sign-in is for:

1. The authorization request's `organization` parameter (the organization's ID or slug),
   when the client has an `organization` setting. A user who isn't a member gets
   `access_denied`.
2. Otherwise, for `required`, or `optional` with the `organization` scope: the user's only
   organization, or the one they pick on the **organization picker** page when they belong
   to several. With `prompt=none` the picker can't be shown, and the answer is
   `account_selection_required`.
3. `required` and no organization: `access_denied` (audited as `login_denied`, reason
   `organization`).

Organization clients use the authorization code flow: the config refuses `organization` on
a client with the device or CIBA grant.

When the organization has an `upstream`, its members sign in through it: a member who
signed in some other way (a password, another provider) is sent to sign in again at that
provider before the code is issued.

### Claims

Tokens for an organization sign-in carry (in the ID token, the access token, userinfo and
introspection):

```json
"org_id": "4bW0fG...",
"org_slug": "acme",
"org_name": "Acme Inc",
"org_roles": ["member", "billing"]
```

`org_roles` starts with the base role. The organization stays with the grant: refreshing
re-reads the membership, and once the user is no longer a member the refresh fails and the
grant is revoked (audited as `refresh_denied`, reason `organization`).

## Home realm discovery

When someone enters an email address at an organization's domain on the sign-in or
sign-up form, and that organization has an `upstream`, Gatehouse sends them to that
provider instead of checking a password (the UI follows the `redirect` it answers with).
Addresses at other domains sign in as usual. Domains are matched exactly (subdomains are not
included) and compared in lowercase.
