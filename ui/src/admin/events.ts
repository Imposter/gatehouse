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
const warningEvents = new Set(["mfa_reset", "mfa_removed", "password_removed", "passkey_removed", "phone_removed", "identity_unlinked", "sessions_revoked", "grants_revoked", "client_secret_rotated", "resource_secret_rotated"]);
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
  ["signin", ["login", "login_", "logout", "signup", "step_up", "many_failed_logins", "captcha_failed", "account_locked", "account_locked_out", "account_unlocked", "second_factor_locked", "terms_accepted", "session_revoked", "sessions_revoked"]],
  ["mfa", ["mfa_", "passkey_", "recovery_code", "recovery_codes_", "phone_"]],
  ["users", ["user_", "account_", "profile_", "attributes_", "email_", "password_", "required_actions_", "identity_", "impersonation_"]],
  ["access", ["group_", "org_", "role_assigned", "role_unassigned"]],
  ["apps", ["client_", "resource_", "role_", "grant_", "grants_", "code_", "token_", "refresh_", "consent_", "device_", "ciba_", "backchannel_"]],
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
