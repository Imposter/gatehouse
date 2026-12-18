import { request } from "../api";
import { base, entityPath, query as q, type EntityKind, type Level } from "./paths";

// The admin API, typed, as the console calls it: the same endpoints (and handlers) as the
// token API under /admin/api/v1, authorized by the console session. Every call, reads
// included, carries the session's CSRF token.

export { covers, entityPath, type EntityKind, type Level } from "./paths";

export interface ConsoleSession {
  user: APIUser;
  level: Level;
  impersonate: boolean;
  csrf: string;
  realm: string;
  issuer: string;
  recent_auth: boolean;
  reauth_url: string;
  account_url: string;
  runtime_config: boolean;
  /** Clients, resources and roles are changed in the configuration file. */
  config_file: boolean;
  theme: string;
  /** The server's realms, each with its own console (and its own sign-in). */
  realms?: RealmLink[];
}

export interface RealmLink {
  id: string;
  issuer: string;
  /** The realm's own console. */
  console: string;
}

export interface APIUser {
  id: string;
  email?: string;
  name?: string;
  picture?: string;
  upstream: string;
}

export interface User {
  id: string;
  upstream: string;
  upstream_sub: string;
  email?: string;
  email_verified: boolean;
  name?: string;
  picture?: string;
  created_at: number;
  last_login_at: number;
  disabled: boolean;
  locale?: string;
}

export interface Session {
  id: string;
  upstream: string;
  auth_time: number;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
  user_agent: string;
  ip: string;
  amr?: string[];
  impersonator_id?: string;
}

export interface Grant {
  id: string;
  client_id: string;
  user_id: string;
  resource: string;
  scopes: string[];
  auth_time: number;
  created_at: number;
  last_used_at: number;
  expires_at: number;
  revoked_at?: number;
  revoked_reason?: string;
  org_id?: string;
}

export interface UserDetail {
  user: User;
  sessions: Session[];
  grants: Grant[];
  /** The user's own console level, "" for none. */
  console: Level | "";
}

export interface AudienceRoles {
  client_id?: string;
  resource?: string;
  roles: string[];
}

export interface RoleAssignment {
  target?: string;
  role: string;
  created_at: number;
}

export interface UserAccess {
  groups: string[];
  paths: string[];
  roles: string[];
  assigned: RoleAssignment[];
  clients: AudienceRoles[];
}

/**
 * A user's custom attribute values, by attribute name. The attributes are the realm's
 * configuration (open-ended), so this is a map.
 */
export type Attributes = Record<string, unknown>;

export interface AuditEvent {
  id: number;
  ts: number;
  event: string;
  client_id?: string;
  user_id?: string;
  resource?: string;
  grant_id?: string;
  ip?: string;
  /** The event's details (open-ended: they differ by event). */
  detail?: Record<string, unknown>;
}

export interface Counts {
  users: number;
  disabled_users: number;
  active_sessions: number;
  active_grants: number;
  groups: number;
  organizations: number;
}

export interface Dashboard {
  counts: Counts;
  clients: number;
  resources: number;
  roles: number;
  outboxes: { queue: string; pending: number; oldest_age_seconds: number }[];
  webhooks: { id: string; pending: number; failed: number }[];
  recent_audit: AuditEvent[];
  problems: { kind: string; name: string; problem: string }[];
  /** The instances sharing the database (seen in the last 2 minutes). */
  instances: InstanceSummary;
}

/** The live instances with one config hash, or one version. */
export interface InstanceGroup {
  /** The config file's SHA-256 (hex), or the version. */
  value: string;
  instances: number;
  hostnames: string[];
  /** The instance that answered is one of them. */
  current: boolean;
}

/** The live instances, and whether they run more than one configuration or version. */
export interface InstanceSummary {
  live: number;
  config_drift: boolean;
  version_drift: boolean;
  /** Most instances first. */
  configs: InstanceGroup[];
  versions: InstanceGroup[];
}

/** GET /instances: one running instance. */
export interface Instance {
  id: string;
  hostname: string;
  version: string;
  config_hash: string;
  started_at: number;
  seen_at: number;
  current: boolean;
}

export interface Group {
  name: string;
  description: string;
  parent?: string;
  path: string;
  source: "config" | "database";
}

export interface GroupDetail extends Group {
  members?: APIUser[];
}

export interface Organization {
  id: string;
  slug: string;
  name: string;
  domains: string[];
  upstream?: string;
  created_at: number;
}

export interface OrgMember {
  user: APIUser;
  role: string;
  roles: string[];
}

export interface OrgInvite {
  id: string;
  org_id: string;
  email: string;
  role: string;
  roles?: string[];
  invited_by: string;
  created_at: number;
  expires_at: number;
}

export interface OrgDetail extends Organization {
  members: OrgMember[];
  invitations: OrgInvite[];
}

/** A client, resource or role: from the configuration file (read-only) or the database. */
export interface Entity {
  kind: EntityKind;
  name: string;
  source: "config" | "database";
  /** The definition, in the configuration file's shape (its fields differ by kind). */
  spec: unknown;
  has_secret: boolean;
  created_at?: number;
  updated_at?: number;
  created_by?: string;
  updated_by?: string;
  problem?: string;
}

/** A client in the list: its ID and display name besides the entity (whose name is the ID's display name). */
export interface ClientItem extends Entity {
  client_id: string;
  public: boolean;
  redirect_uris: string[];
  first_party: boolean;
}

export interface EntityChange {
  entity: Entity;
  /** A new secret: shown once, never stored in the clear. */
  secret?: string;
}

export interface SAMLServiceProvider {
  entity_id: string;
  name?: string;
  acs_urls: string[];
  /** The metadata URL, or "file" or "config" (none: the endpoints are in the configuration). */
  metadata: string;
  name_id_format: "persistent" | "email";
  sign_assertion: boolean;
  sign_response: boolean;
  encrypt_assertion: boolean;
  want_authn_requests_signed: boolean;
  allow_idp_initiated: boolean;
  attributes: string[];
}

export interface SAMLOverview {
  enabled: boolean;
  entity_id?: string;
  metadata_url?: string;
  service_providers: SAMLServiceProvider[];
}

export interface Webhook {
  id: string;
  url: string;
  events: string[];
  include_pii: boolean;
  pending: number;
  failed: number;
}

export interface WebhookDelivery {
  id: number;
  webhook_id: string;
  msg_id: string;
  event_type: string;
  status: "pending" | "delivered" | "failed";
  attempts: number;
  created_at: number;
  next_at?: number;
  last_attempt_at?: number;
  last_status?: number;
  last_error?: string;
  delivered_at?: number;
  expires_at: number;
}

export interface Invitation {
  user: User;
  link: string;
  emailed: boolean;
}

export interface Redirect {
  redirect: string;
}

const e = encodeURIComponent;

/** The console's calls, with the session's CSRF token. */
export function adminApi(csrf: string) {
  const call = <T>(method: string, path: string, body?: unknown) => request<T>(method, path, csrf, body);
  return {
    session: () => request<ConsoleSession>("GET", `${base}/console/session`),
    stats: () => call<Dashboard>("GET", `${base}/stats`),
    settings: () => call<{ realm: string; yaml: string }>("GET", `${base}/settings`),

    users: (search: string) => call<{ users: User[] }>("GET", `${base}/users${q({ q: search })}`),
    user: (id: string) => call<UserDetail>("GET", `${base}/users/${e(id)}`),
    invite: (email: string, name: string) => call<Invitation>("POST", `${base}/users`, { email, name }),
    deleteUser: (id: string) => call<void>("DELETE", `${base}/users/${e(id)}`),
    setDisabled: (id: string, disabled: boolean) => call<void>("POST", `${base}/users/${e(id)}/${disabled ? "disable" : "enable"}`, {}),
    unlock: (id: string) => call<void>("POST", `${base}/users/${e(id)}/unlock`, {}),
    resetMFA: (id: string) => call<void>("POST", `${base}/users/${e(id)}/reset-mfa`, {}),
    resetLink: (id: string) => call<{ link: string }>("POST", `${base}/users/${e(id)}/reset-link`, {}),
    revokeSession: (id: string, session: string) => call<void>("DELETE", `${base}/users/${e(id)}/sessions/${e(session)}`),
    impersonate: (id: string, reason: string) => call<Redirect>("POST", `${base}/users/${e(id)}/impersonate`, { reason }),
    access: (id: string) => call<UserAccess>("GET", `${base}/users/${e(id)}/access`),
    assignRole: (id: string, role: string, client_id = "", resource = "") =>
      call<void>("POST", `${base}/users/${e(id)}/roles`, { role, client_id, resource }),
    unassignRole: (id: string, role: string, client_id = "", resource = "") =>
      call<void>("DELETE", `${base}/users/${e(id)}/roles/${e(role)}${q({ client_id, resource })}`),
    attributes: (id: string) => call<{ attributes: Attributes }>("GET", `${base}/users/${e(id)}/attributes`),
    setAttributes: (id: string, attributes: Attributes) =>
      call<{ attributes: Attributes }>("PATCH", `${base}/users/${e(id)}/attributes`, { attributes }),
    grants: (f: { user_id?: string; client_id?: string; all?: boolean } = {}) =>
      call<{ grants: Grant[] }>("GET", `${base}/grants${q({ user_id: f.user_id, client_id: f.client_id, all: f.all ? "true" : undefined })}`),
    revokeGrant: (id: string) => call<void>("POST", `${base}/grants/${e(id)}/revoke`, {}),

    groups: () => call<{ groups: Group[] }>("GET", `${base}/groups`),
    group: (name: string) => call<GroupDetail>("GET", `${base}/groups/${e(name)}`),
    createGroup: (name: string, description: string, parent: string) =>
      call<Group>("POST", `${base}/groups`, { name, description, parent: parent || undefined }),
    updateGroup: (name: string, description: string) => call<Group>("PATCH", `${base}/groups/${e(name)}`, { description }),
    deleteGroup: (name: string) => call<void>("DELETE", `${base}/groups/${e(name)}`),
    addMember: (name: string, user_id: string) => call<GroupDetail>("POST", `${base}/groups/${e(name)}/members`, { user_id }),
    removeMember: (name: string, user: string) => call<void>("DELETE", `${base}/groups/${e(name)}/members/${e(user)}`),

    orgs: () => call<{ organizations: Organization[] }>("GET", `${base}/organizations`),
    org: (id: string) => call<OrgDetail>("GET", `${base}/organizations/${e(id)}`),
    createOrg: (name: string, slug: string, domains: string[]) => call<Organization>("POST", `${base}/organizations`, { name, slug, domains }),
    updateOrg: (id: string, name: string, domains: string[]) => call<Organization>("PATCH", `${base}/organizations/${e(id)}`, { name, domains }),
    deleteOrg: (id: string) => call<void>("DELETE", `${base}/organizations/${e(id)}`),
    setOrgMember: (id: string, user: string, role: string) => call<void>("PUT", `${base}/organizations/${e(id)}/members/${e(user)}`, { role }),
    removeOrgMember: (id: string, user: string) => call<void>("DELETE", `${base}/organizations/${e(id)}/members/${e(user)}`),
    inviteToOrg: (id: string, email: string, role: string) => call<OrgInvite>("POST", `${base}/organizations/${e(id)}/invitations`, { email, role }),
    revokeOrgInvite: (id: string, inv: string) => call<void>("DELETE", `${base}/organizations/${e(id)}/invitations/${e(inv)}`),

    clients: () => call<{ clients: ClientItem[] }>("GET", entityPath("client")),
    resources: () => call<{ resources: Entity[] }>("GET", entityPath("resource")),
    roles: () => call<{ roles: Entity[] }>("GET", entityPath("role")),
    /** Creates an entity. A role's name is its path; a client's and a resource's are in the spec. */
    createEntity: (kind: EntityKind, spec: unknown, name?: string) =>
      call<EntityChange>("POST", kind === "role" ? entityPath(kind, name ?? "") : entityPath(kind), spec),
    updateEntity: (kind: EntityKind, name: string, spec: unknown) => call<EntityChange>("PUT", entityPath(kind, name), spec),
    deleteEntity: (kind: EntityKind, name: string) => call<void>("DELETE", entityPath(kind, name)),
    rotateSecret: (kind: EntityKind, name: string) => call<EntityChange>("POST", entityPath(kind, name, "/secret"), {}),

    webhooks: () => call<{ webhooks: Webhook[] }>("GET", `${base}/webhooks`),
    saml: () => call<SAMLOverview>("GET", `${base}/saml`),
    deliveries: (id: string, status: string) =>
      call<{ deliveries: WebhookDelivery[] }>("GET", `${base}/webhooks/${e(id)}/deliveries${q({ status, limit: 100 })}`),
    redeliver: (id: string, delivery: number) => call<void>("POST", `${base}/webhooks/${e(id)}/deliveries/${delivery}/redeliver`, {}),
    testWebhook: (id: string) => call<{ msg_id: string }>("POST", `${base}/webhooks/${e(id)}/test`, {}),

    audit: (event: string, user_id: string, before?: number, limit = 50) =>
      call<{ events: AuditEvent[] }>("GET", `${base}/audit${q({ event, user_id, before, limit })}`),
  };
}

export type AdminApi = ReturnType<typeof adminApi>;
