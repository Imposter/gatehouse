import { useMemo } from "react";
import { request } from "../../api";
import type { APIUser, AuditEvent, Grant, Group, Organization, OrgInvite, Session, User } from "../adminApi";
import { useConsole } from "../context";
import { base, query as q } from "../paths";
import type { AttributeType, RequiredAction, UserStatus } from "../pages/peopleLogic";

// The People pages' calls and the shapes they read (docs/admin.md, "Response shapes"):
// the paged user list, one user with their security settings, the profile and required
// actions, passkeys and linked sign-ins, sessions, attribute definitions, a user's audit
// events, grants with their user and client, and organizations with their members.

/** A user as the list and the user page show them (the list adds mfa and locked_until). */
export interface PersonUser extends User {
  phone?: string;
  phone_verified?: boolean;
  required_actions?: RequiredAction[];
  terms_version?: string;
  terms_accepted_at?: number;
}

export interface UserRow extends PersonUser {
  mfa: { totp: boolean; passkeys: number; phone: boolean };
  /** When the lockout ends (unix seconds); 0 when not locked. */
  locked_until: number;
}

/** A sign-in provider, for the upstream filter ("local", password accounts, is not in it). */
export interface Upstream {
  id: string;
  name: string;
  kind: "upstream" | "ldap";
}

export interface UserPage {
  users: UserRow[];
  next_cursor: string;
  total: number;
  upstreams: Upstream[];
}

export interface UserSecurity {
  locked_until: number;
  failed_attempts: number;
  has_password: boolean;
  /** An emailed code signs the user in. */
  email_sign_in: boolean;
  password_owner?: "directory_account" | "provisioned_account";
  totp: boolean;
  phone: string;
  phone_verified: boolean;
  recovery_codes_left: number;
  passkeys: number;
  sign_in_methods: number;
}

export interface UserPasskey {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number;
}

export interface UserIdentity {
  id: string;
  upstream: string;
  provider: string;
  subject: string;
  email: string;
  linked_at: number;
  last_login_at: number;
  directory: boolean;
  configured: boolean;
}

export interface UserOrg {
  id: string;
  slug: string;
  name: string;
  role: string;
  roles: string[];
  joined_at: number;
}

/** A session as the user page lists it (amr: space-separated methods). */
export type UserSession = Omit<Session, "amr"> & { amr?: string };

export interface UserFull {
  user: PersonUser;
  console: "" | "viewer" | "operator" | "admin";
  sessions: UserSession[];
  grants: Grant[];
  security: UserSecurity;
  passkeys: UserPasskey[];
  identities: UserIdentity[];
  organizations: UserOrg[];
  directory?: { kind: "ldap" | "scim"; id: string };
}

/** A realm attribute definition (GET /attributes). */
export interface AttributeDef {
  name: string;
  type: AttributeType;
  label?: string;
  description?: string;
  user_editable: boolean;
  required_at_signup: boolean;
  pattern?: string;
  max_length?: number;
  max_items?: number;
}

/** A grant as GET /grants lists it, with its user and client named. */
export interface GrantRow extends Grant {
  user_email: string;
  user_name: string;
  client_name: string;
  active: boolean;
  amr?: string;
}

export interface AuditPage {
  events: AuditEvent[];
  next_before: number;
}

export interface OrgMemberRow {
  user: APIUser;
  role: string;
  roles: string[];
  joined_at: number;
}

export interface OrgFull extends Organization {
  members: OrgMemberRow[];
  invitations: OrgInvite[];
  /** The realm's custom organization roles, besides owner, admin and member. */
  custom_roles: string[];
}

export interface OrgInvitation {
  invitation: OrgInvite;
  link: string;
  emailed: boolean;
}

export interface UserInvitation {
  user: PersonUser;
  link: string;
  emailed: boolean;
}

/** Attribute values to set: null removes one. Open-ended by name (the realm's configuration). */
export type AttributeChanges = Record<string, string | number | boolean | string[] | null>;

const e = encodeURIComponent;

export function peopleApi(csrf: string) {
  const call = <T>(method: string, path: string, body?: unknown) => request<T>(method, path, csrf, body);
  return {
    usersPage: (f: { q?: string; status?: UserStatus | ""; upstream?: string; cursor?: string; limit?: number }) =>
      call<UserPage>("GET", `${base}/users${q({ q: f.q, status: f.status, upstream: f.upstream, cursor: f.cursor, limit: f.limit })}`),
    invite: (email: string, name: string) => call<UserInvitation>("POST", `${base}/users`, { email, name }),
    user: (id: string) => call<UserFull>("GET", `${base}/users/${e(id)}`),
    updateUser: (id: string, patch: { name?: string; email?: string; email_verified?: boolean }) => call<PersonUser>("PATCH", `${base}/users/${e(id)}`, patch),
    setRequiredActions: (id: string, actions: RequiredAction[]) => call<void>("PUT", `${base}/users/${e(id)}/required-actions`, { actions }),
    deletePasskey: (id: string, pk: string) => call<void>("DELETE", `${base}/users/${e(id)}/passkeys/${e(pk)}`),
    unlinkIdentity: (id: string, identity: string) => call<void>("DELETE", `${base}/users/${e(id)}/identities/${e(identity)}`),
    revokeSessions: (id: string, grants: boolean) => call<{ sessions: number; grants: number }>("POST", `${base}/users/${e(id)}/sessions/revoke`, { grants }),
    attributeDefs: () => call<{ attributes: AttributeDef[] }>("GET", `${base}/attributes`),
    setAttributes: (id: string, attributes: AttributeChanges) => call<{ attributes: Record<string, unknown> }>("PATCH", `${base}/users/${e(id)}/attributes`, { attributes }),
    audit: (f: { user_id?: string; before?: number; limit?: number }) => call<AuditPage>("GET", `${base}/audit${q({ user_id: f.user_id, before: f.before, limit: f.limit })}`),
    grants: (f: { user_id?: string; client_id?: string; all?: boolean }) =>
      call<{ grants: GrantRow[] }>("GET", `${base}/grants${q({ user_id: f.user_id, client_id: f.client_id, all: f.all ? "true" : undefined })}`),

    updateGroup: (name: string, change: { description?: string; parent?: string }) => call<Group>("PATCH", `${base}/groups/${e(name)}`, change),

    org: (id: string) => call<OrgFull>("GET", `${base}/organizations/${e(id)}`),
    createOrg: (spec: { name: string; slug: string; domains: string[]; upstream: string }) => call<Organization>("POST", `${base}/organizations`, spec),
    updateOrg: (id: string, change: { name?: string; domains?: string[]; upstream?: string }) => call<Organization>("PATCH", `${base}/organizations/${e(id)}`, change),
    setOrgMember: (id: string, user: string, role: string, roles: string[]) => call<void>("PUT", `${base}/organizations/${e(id)}/members/${e(user)}`, { role, roles }),
    inviteToOrg: (id: string, email: string, role: string, roles: string[]) => call<OrgInvitation>("POST", `${base}/organizations/${e(id)}/invitations`, { email, role, roles }),
  };
}

export type PeopleApi = ReturnType<typeof peopleApi>;

/** The People calls with the console session's CSRF token. */
export function usePeopleApi(): PeopleApi {
  const { session } = useConsole();
  return useMemo(() => peopleApi(session.csrf), [session.csrf]);
}
