import { useMemo } from "react";
import { request } from "../../api";
import type { AuditEvent, Dashboard, Instance, InstanceSummary, RealmLink, User, Webhook, WebhookDelivery } from "../adminApi";
import { useConsole } from "../context";
import { base, query as q } from "../paths";
import type { SettingsSchema } from "../settingsForm";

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

/** GET /instances: the instances seen in the last 2 minutes, first started first. */
export interface OpsInstances extends InstanceSummary {
  instances: Instance[];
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

/** One top-level setting, as GET /settings describes it for the realm. */
export interface Setting {
  key: string;
  /** server: the server's, for every realm; realm: only ever a realm's own; shared: set for every realm, and a realm may set its own. */
  scope: "server" | "realm" | "shared";
  /** Where the realm's value comes from: its entry in realms, the file's top level, or the defaults. */
  source: "realm" | "top" | "default";
  /** The file's text for it, secrets redacted: in the realm's entry, and at the top level. */
  realm_yaml?: string;
  top_yaml?: string;
  /** What the realm uses, defaults filled in, secrets redacted. */
  effective: string;
  /** A change is applied when the server restarts. */
  restart?: boolean;
  /** Why it isn't changed here: elsewhere (its own page), anchors (YAML anchors share it). */
  locked?: string;
}

export interface SettingsDoc {
  realm: string;
  realms: RealmLink[];
  /** The server has a config file to change. */
  editable: boolean;
  /** The file has a realms list: a setting can be the realm's own or every realm's. */
  multi: boolean;
  /** The file as read; a change is made against it. */
  hash?: string;
  settings: Setting[];
  /** The whole effective configuration, secrets redacted. */
  yaml: string;
}

/** A change to one setting: its YAML (what goes under the key; empty removes it) at the top level or in the realm's entry. */
export interface SettingChange {
  key: string;
  at: "top" | "realm";
  yaml: string;
  hash: string;
}

export interface SettingPreview {
  /** A unified diff of the file; empty when the change leaves it as it is. */
  diff: string;
  /** Why the server wouldn't load the file with the change. */
  problem?: string;
  /** The same, field by field, where the server can tell. */
  problems?: ConfigProblem[];
  restart?: boolean;
}

/** What a problem is, for wording it: the server's message is English. */
export type ProblemCode = "unknown_field" | "wrong_type" | "not_option" | "too_small" | "too_large" | "invalid";

/** One reason the server wouldn't load the file, at a field. */
export interface ConfigProblem {
  /** The realm's id, when the problem is in a realm's entry. */
  realm?: string;
  /** Where, from the top of the file (or of the realm's entry): keys and list indexes. */
  path: (string | number)[];
  field?: string;
  line?: number;
  code: ProblemCode;
  /** The server's English sentence. */
  message: string;
  /** The known field it most likely meant (unknown_field). */
  suggestion?: string;
  /** The kind of value it wants (wrong_type). */
  want?: string;
  /** The limit it passed (too_small, too_large). */
  limit?: string;
}

/** The config fields' words in one language: catalog key to text. */
export interface SettingsWords {
  locale: string;
  words: Record<string, string>;
}

export interface SettingSaved {
  changed: boolean;
  hash: string;
  restart_required?: boolean;
}

/** The change that switches a feature: the field at path (from the top) set to the YAML value on or off; options for a small enum. */
export interface FeatureToggle {
  key: string;
  path: string;
  on: string;
  off: string;
  options?: string[];
}

/** Something a feature needs, which the server checks when the file loads. */
export interface FeatureRequirement {
  /** email, local, sms, otlp, cimd_hosts, terms or console. */
  id: string;
  /** The setting that provides it. */
  key: string;
  met: boolean;
}

/** GET /features: one feature of the realm, worked out from its configuration. */
export interface Feature {
  id: string;
  group: "sign_in" | "security" | "protocols" | "integrations" | "operations";
  on: boolean;
  /** The top-level setting that controls it, and the field (from the top). */
  key: string;
  path: string;
  /** The field's value, for a small enum (local.signup). */
  value?: string;
  /** Set where one field switches it; otherwise it is changed on its setting. */
  toggle?: FeatureToggle;
  requires?: FeatureRequirement[];
}

export interface FeaturesDoc {
  realm: string;
  features: Feature[];
}

const e = encodeURIComponent;

/** The Operations calls, with the console session's CSRF token. */
export function opsApi(csrf: string) {
  const call = <T>(method: string, path: string, body?: unknown) => request<T>(method, path, csrf, body);
  return {
    stats: () => call<OpsStats>("GET", `${base}/stats`),
    instances: () => call<OpsInstances>("GET", `${base}/instances`),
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
    /** Sends a test email or text message now; a provider's refusal is in failure. */
    testSend: (kind: TestKind, to: string) => call<TestSendResult>("POST", `${base}/${kind}/test`, { to }),

    settings: () => call<SettingsDoc>("GET", `${base}/settings`),
    /** Each setting's shape, from the config types: what its form is made from. */
    settingsSchema: () => call<SettingsSchema>("GET", `${base}/settings/schema`),
    /** The fields' and options' words in a language (the page's when none is given). */
    settingsWords: (locale?: string) => call<SettingsWords>("GET", `${base}/settings/words${q({ locale })}`),
    features: () => call<FeaturesDoc>("GET", `${base}/features`),
    previewSetting: (c: SettingChange) => call<SettingPreview>("POST", `${base}/settings/preview`, c),
    saveSetting: (c: SettingChange) => call<SettingSaved>("PUT", `${base}/settings`, c),
  };
}

/** What a test message goes through: email or text messages. */
export type TestKind = "mail" | "sms";

/** A test send: the provider it went through, and its answer if it refused. */
export interface TestSendResult {
  provider: string;
  failure?: string;
}

export type OpsApi = ReturnType<typeof opsApi>;

/** The Operations calls for the signed-in console session. */
export function useOps(): OpsApi {
  const { session } = useConsole();
  return useMemo(() => opsApi(session.csrf), [session.csrf]);
}
