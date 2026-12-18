import { useMemo } from "react";
import { request } from "../../api";
import type { AuditEvent, Dashboard, User, Webhook, WebhookDelivery } from "../adminApi";
import { useConsole } from "../context";
import { base, query as q } from "../paths";

// The admin API calls of the Operations pages (dashboard, directories, webhooks, audit,
// settings), typed as docs/admin.md's "Response shapes" give them.

export type { AuditEvent, Webhook } from "../adminApi";

/** GET /stats: the dashboard's counts, with the last 24 hours from the audit log. */
export interface OpsStats extends Dashboard {
  /** Completed sign-ins (each starts a session). */
  logins_24h: number;
  /** The users who signed in. */
  active_users_24h: number;
  failed_logins_24h: number;
}

/** What one directory sync did. */
export interface SyncCounts {
  /** Entries the search found. */
  entries: number;
  /** Linked accounts checked. */
  users: number;
  disabled: number;
  /** Accounts enabled again. */
  enabled: number;
}

export interface DirectorySync {
  name: string;
  last_run_at?: number;
  last_result?: "ok" | "failed";
  last_error?: string;
  running: boolean;
  last?: SyncCounts;
  next_run_at?: number;
}

/** GET /directories: one LDAP directory and its last sync. */
export interface Directory {
  id: string;
  name: string;
  url: string;
  sync_interval?: string;
  /** 0: no periodic sync, only on demand. */
  sync_interval_seconds: number;
  mapped_groups: string[];
  /** Accounts linked to the directory. */
  users: number;
  sync: DirectorySync;
}

export interface SCIMClient {
  id: string;
  users: number;
  groups: number;
  disabled_users: number;
  last_activity_at: number;
}

/** GET /scim (404 when SCIM is off). */
export interface SCIMOverview {
  endpoint: string;
  delete: "disable" | "delete";
  trust_email: boolean;
  link_upstream?: string;
  local_passwords: boolean;
  /** Gatehouse attribute -> SCIM attribute: the configuration's own names, so a map. */
  attributes: Record<string, string>;
  clients: SCIMClient[];
}

/** GET /audit/events: an event name and the webhook event it is sent as ("" for none). */
export interface AuditEventName {
  name: string;
  webhook_type: string;
}

export interface AuditPage {
  events: AuditEvent[];
  /** The `before` of the next (older) page, 0 after the last. */
  next_before: number;
}

export interface AuditQuery {
  event?: string;
  user_id?: string;
  client_id?: string;
  ip?: string;
  since?: number;
  until?: number;
  before?: number;
  limit?: number;
}

/** The body a webhook delivery sends: the envelope is fixed, `data` differs by event. */
export interface WebhookPayload {
  type: string;
  timestamp: string;
  /** The event's own fields (open-ended: they differ by event type). */
  data: Record<string, unknown>;
}

export interface Delivery extends WebhookDelivery {
  payload?: WebhookPayload;
}

export interface SettingsDoc {
  realm: string;
  yaml: string;
}

const e = encodeURIComponent;

/** The Operations calls, with the console session's CSRF token. */
export function opsApi(csrf: string) {
  const call = <T>(method: string, path: string, body?: unknown) => request<T>(method, path, csrf, body);
  return {
    stats: () => call<OpsStats>("GET", `${base}/stats`),
    /** How many users a status filter matches (locked, disabled, ...), from the users list's total. */
    userCount: async (status: string) => (await call<{ total: number }>("GET", `${base}/users${q({ status, limit: 1 })}`)).total,
    /** One user by ID, for showing a name instead of the ID (undefined when there's none). */
    userById: async (id: string) => (await call<{ users: User[] }>("GET", `${base}/users${q({ q: id, limit: 1 })}`)).users.find((u) => u.id === id),

    directories: () => call<Directory[]>("GET", `${base}/directories`),
    syncDirectory: (id: string) => call<SyncCounts>("POST", `${base}/directories/${e(id)}/sync`, {}),
    scim: () => call<SCIMOverview>("GET", `${base}/scim`),

    auditEvents: () => call<{ events: AuditEventName[] }>("GET", `${base}/audit/events`),
    audit: (f: AuditQuery) => call<AuditPage>("GET", `${base}/audit${q({ ...f })}`),

    webhooks: () => call<{ webhooks: Webhook[] }>("GET", `${base}/webhooks`),
    deliveries: (id: string, status: string, limit = 500) =>
      call<{ deliveries: Delivery[] }>("GET", `${base}/webhooks/${e(id)}/deliveries${q({ status, limit, payload: "true" })}`),
    redeliver: (id: string, delivery: number) => call<void>("POST", `${base}/webhooks/${e(id)}/deliveries/${delivery}/redeliver`, {}),
    testWebhook: (id: string) => call<{ msg_id: string }>("POST", `${base}/webhooks/${e(id)}/test`, {}),

    settings: () => call<SettingsDoc>("GET", `${base}/settings`),
  };
}

export type OpsApi = ReturnType<typeof opsApi>;

/** The Operations calls for the signed-in console session. */
export function useOps(): OpsApi {
  const { session } = useConsole();
  return useMemo(() => opsApi(session.csrf), [session.csrf]);
}
