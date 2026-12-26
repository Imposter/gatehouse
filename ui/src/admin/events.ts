// Audit events as people read them: a label, a tone for its badge and a group for the event
// picker. Shared by every view that lists audit events. No imports, so the tests run this
// as it is.
//
//   <Badge tone={eventTone(e.event)}>{eventLabel(e.event, t)}</Badge>

/** The console's t(), or anything shaped like it. */
type Translate = (key: string, vars?: Record<string, string>) => string;

/** The badge tones an event can have (a subset of the components' Tone). */
export type EventTone = "success" | "danger" | "warning" | "neutral" | "info";

/** The picker's groups, in the order they are shown. */
export const eventGroups = ["signin", "users", "mfa", "apps", "access", "integrations", "other"] as const;
export type EventGroup = (typeof eventGroups)[number];

/** "user_disabled" -> "User disabled": for an event the catalogs don't name yet. */
export function humanizeEvent(name: string): string {
  const s = name.replace(/[_.]+/g, " ").trim();
  return s ? s[0].toUpperCase() + s.slice(1) : name;
}

/** The event's human label ("Signed in" for login), in the console's language. */
export function eventLabel(name: string, t: Translate): string {
  const key = `admin.ops.event.${name}`;
  const label = t(key);
  return label === key ? humanizeEvent(name) : label;
}

const dangerEvents = new Set([
  "account_locked",
  "account_locked_out",
  "account_deleted",
  "second_factor_locked",
  "user_disabled",
  "many_failed_logins",
  "scim_auth_failed",
  "captcha_failed",
  "mail_dropped",
  "sms_dropped",
]);
const warningEvents = new Set(["sign_in_refused", "mfa_reset", "mfa_removed", "password_removed", "passkey_removed", "phone_removed", "identity_unlinked", "sessions_revoked", "grants_revoked", "client_secret_rotated", "resource_secret_rotated"]);
const successEvents = new Set([
  "login",
  "signup",
  "user_created",
  "user_enabled",
  "account_unlocked",
  "directory_synced",
  "mfa_added",
  "passkey_added",
  "email_verified",
  "phone_verified",
  "password_set",
  "password_changed",
  "identity_linked",
  "org_invitation_accepted",
  "device_approved",
  "ciba_approved",
]);

/** The tone of an event's badge: failures and lockouts danger, removals warning, support sessions info. */
export function eventTone(name: string): EventTone {
  if (dangerEvents.has(name) || /(_failed|_denied|_rejected|reuse_detected)$/.test(name)) return "danger";
  if (warningEvents.has(name) || /_deleted$/.test(name)) return "warning";
  if (name.startsWith("impersonation_")) return "info";
  if (successEvents.has(name)) return "success";
  return "neutral";
}

// First match wins: [group, exact names or prefixes ending in "_"].
const groupRules: [EventGroup, string[]][] = [
  ["signin", ["login", "login_", "sign_in_refused", "logout", "signup", "step_up", "many_failed_logins", "wrong_password_notified", "captcha_failed", "account_locked", "account_locked_out", "account_unlocked", "second_factor_locked", "terms_accepted", "session_revoked", "sessions_revoked"]],
  ["mfa", ["mfa_", "passkey_", "recovery_code", "recovery_codes_", "phone_"]],
  ["users", ["user_", "account_", "profile_", "attributes_", "email_", "password_", "required_actions_", "identity_", "impersonation_"]],
  ["access", ["group_", "org_", "role_assigned", "role_unassigned"]],
  ["apps", ["app_", "client_", "resource_", "role_", "grant_", "grants_", "code_", "token_", "refresh_", "consent_", "device_", "ciba_", "backchannel_"]],
  ["integrations", ["directory_", "scim_", "saml_", "mail_", "sms_"]],
];

/** Which of the picker's groups an event belongs to. */
export function eventGroup(name: string): EventGroup {
  for (const [g, rules] of groupRules) {
    if (rules.some((r) => (r.endsWith("_") ? name.startsWith(r) : name === r || name.startsWith(r + "_")))) return g;
  }
  return "other";
}

/** Event names by group, in the picker's order, each group sorted by label. Empty groups are left out. */
export function groupEvents(names: string[], t: Translate): { group: EventGroup; events: { name: string; label: string }[] }[] {
  return eventGroups
    .map((group) => ({
      group,
      events: names
        .filter((n) => eventGroup(n) === group)
        .map((name) => ({ name, label: eventLabel(name, t) }))
        .sort((a, b) => a.label.localeCompare(b.label)),
    }))
    .filter((g) => g.events.length > 0);
}

// ---- webhook event types ----------------------------------------------------------------------
// A webhook delivery names its event type ("user.created", "login.succeeded"): each comes from
// one or more audit events (internal/webhooks), so it takes the label of the audit event it
// comes from. Most are that event's name with "." for "_"; the rest are listed here.

const typeEvents: Record<string, string> = {
  "user.deleted": "account_deleted",
  "user.locked": "account_locked",
  "user.unlocked": "account_unlocked",
  "user.required_actions_set": "required_actions_set",
  "user.terms_accepted": "terms_accepted",
  "login.succeeded": "login",
  "login.stepped_up": "step_up",
  "mfa.enrolled": "mfa_added",
  "mfa.recovery_codes_created": "recovery_codes_created",
  "mfa.recovery_code_used": "recovery_code_used",
  "org.invitation_created": "org_invited",
  "security.many_failed_logins": "many_failed_logins",
  "security.captcha_failed": "captcha_failed",
  "security.scim_auth_failed": "scim_auth_failed",
  // Types several different events share have labels of their own (admin.ops.event.<id>).
  "session.ended": "session_ended",
  "token.reuse_detected": "token_reuse_detected",
  "security.saml_rejected": "saml_rejected",
  "org.member_added": "org_member_added",
  "webhook.test": "webhook_test",
};

/** The audit event whose label and tone a webhook event type takes ("login.succeeded" -> "login"). */
export function typeEvent(type: string): string {
  return typeEvents[type] ?? type.replace(/\./g, "_");
}

/** A webhook event type's human label ("Signed in" for login.succeeded). */
export function webhookTypeLabel(type: string, t: Translate): string {
  return eventLabel(typeEvent(type), t);
}

/** The tone of a webhook event type's badge (its audit event's). */
export function webhookTypeTone(type: string): EventTone {
  return eventTone(typeEvent(type));
}

/** What a webhook subscribes to, as words: "All events", or groups and single types. */
export interface Subscription {
  /** Subscribed to everything ("*"). */
  all: boolean;
  /** Groups whose every type is subscribed, in the picker's order. */
  groups: EventGroup[];
  /** The other subscribed types' labels, sorted. */
  types: string[];
  /** How many types it names (left out for all). */
  count: number;
}

/**
 * Describes a webhook's events. known maps every audit event to its webhook type (GET
 * /audit/events), which says which group each type belongs to; without it (still loading,
 * or it failed) every type is listed by its label.
 */
export function describeSubscription(events: string[], t: Translate, known?: { name: string; webhook_type: string }[]): Subscription {
  if (events.includes("*")) return { all: true, groups: [], types: [], count: 0 };
  const groupOf = new Map<string, EventGroup>();
  for (const k of known ?? []) {
    if (k.webhook_type && !groupOf.has(k.webhook_type)) groupOf.set(k.webhook_type, eventGroup(k.name));
  }
  const byGroup = new Map<EventGroup, string[]>();
  for (const [type, g] of groupOf) byGroup.set(g, [...(byGroup.get(g) ?? []), type]);
  const wanted = new Set(events);
  const groups = eventGroups.filter((g) => (byGroup.get(g)?.length ?? 0) > 1 && byGroup.get(g)!.every((x) => wanted.has(x)));
  const covered = new Set(groups.flatMap((g) => byGroup.get(g)!));
  const types = events
    .filter((e) => !covered.has(e))
    .map((e) => webhookTypeLabel(e, t))
    .sort((a, b) => a.localeCompare(b));
  return { all: false, groups, types, count: wanted.size };
}
