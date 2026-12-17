// The People pages' pure parts: list filters <-> the hash query, a user's status, when
// something happened in words, and typed attribute values. No imports, so the tests run
// this as it is.

/** The user list's statuses (the API's status filter); "" is all. */
export const userStatuses = ["active", "disabled", "locked", "unverified"] as const;
export type UserStatus = (typeof userStatuses)[number];

/** The user list's filters, as the hash query keeps them. */
export type UserFilters = {
  q: string;
  status: UserStatus | "";
  upstream: string;
};

/** The filters in a hash query (#/users?q=dana&status=locked); unknown values are dropped. */
export function userFiltersFrom(query: Record<string, string>): UserFilters {
  const status = (userStatuses as readonly string[]).includes(query.status ?? "") ? (query.status as UserStatus) : "";
  return { q: (query.q ?? "").trim(), status, upstream: (query.upstream ?? "").trim() };
}

/** The filters as a hash query's parameters (empty ones left out by linkWith). */
export function userFiltersQuery(f: UserFilters): Record<string, string | undefined> {
  return { q: f.q.trim() || undefined, status: f.status || undefined, upstream: f.upstream || undefined };
}

/** The grants page's filters. */
export type GrantFilters = {
  /** Matches the user's name or email, or the client, as typed. */
  q: string;
  client: string;
  /** Only this user's grants (from a user's page). */
  user: string;
  revoked: boolean;
};

export function grantFiltersFrom(query: Record<string, string>): GrantFilters {
  return { q: (query.q ?? "").trim(), client: query.client ?? "", user: query.user ?? "", revoked: query.revoked === "1" };
}

export function grantFiltersQuery(f: GrantFilters): Record<string, string | undefined> {
  return { q: f.q.trim() || undefined, client: f.client || undefined, user: f.user || undefined, revoked: f.revoked ? "1" : undefined };
}

/** Whether a grant matches a search: part of the user's name, email or ID, or the client's ID or name. */
export function grantMatches(g: { user_id: string; user_email?: string; user_name?: string; client_id: string; client_name?: string }, q: string): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  return [g.user_name, g.user_email, g.user_id, g.client_id, g.client_name].some((v) => !!v && v.toLowerCase().includes(s));
}

/** What a user row's status badge says, the most pressing first. */
export type UserState = "disabled" | "locked" | "unverified" | "active";

export function userState(u: { disabled: boolean; email?: string; email_verified: boolean; locked_until?: number }, now: number): UserState {
  if (u.disabled) return "disabled";
  if ((u.locked_until ?? 0) > now) return "locked";
  if (u.email && !u.email_verified) return "unverified";
  return "active";
}

/** The strongest second factor a user has, for the list's MFA column. */
export type MFAKind = "passkey" | "totp" | "phone" | "none";

export function mfaKind(m: { totp: boolean; passkeys: number; phone: boolean } | undefined): MFAKind {
  if (!m) return "none";
  if (m.passkeys > 0) return "passkey";
  if (m.totp) return "totp";
  if (m.phone) return "phone";
  return "none";
}

/**
 * When something happened, in words: "never", today or yesterday (with the time), a few
 * days ago (2 to 6), or a date. Days are calendar days in the browser's time zone. In the
 * future: "today", "tomorrow", in a few days, or a date (for expiry times).
 */
export type When =
  | { kind: "never" }
  | { kind: "today" | "yesterday" | "tomorrow" }
  | { kind: "days_ago" | "in_days"; days: number }
  | { kind: "date" };

/** Calendar days from a to b (positive when b is later), in local time. */
export function dayDiff(aUnix: number, bUnix: number): number {
  const day = (u: number) => {
    const d = new Date(u * 1000);
    return Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / 86400000;
  };
  return Math.round(day(bUnix) - day(aUnix));
}

export function whenOf(unix: number | undefined, now: number): When {
  if (!unix) return { kind: "never" };
  const d = dayDiff(unix, now); // > 0: in the past
  if (d === 0) return { kind: "today" };
  if (d === 1) return { kind: "yesterday" };
  if (d === -1) return { kind: "tomorrow" };
  if (d >= 2 && d <= 6) return { kind: "days_ago", days: d };
  if (d <= -2 && d >= -6) return { kind: "in_days", days: -d };
  return { kind: "date" };
}

/** The required actions an operator can set, in the order the form lists them. */
export const requiredActions = ["verify_email", "update_password", "configure_totp", "configure_mfa", "accept_terms", "update_profile"] as const;
export type RequiredAction = (typeof requiredActions)[number];

/** An attribute definition's type (GET /attributes). */
export type AttributeType = "string" | "bool" | "int" | "string_list";

/** A form's text for an attribute's value: "" for none; a list as one item per entry. */
export type AttrInput = string | boolean | string[];

/** The form value of a stored attribute value. */
export function attrInput(type: AttributeType, v: unknown): AttrInput {
  switch (type) {
    case "bool":
      return v === true;
    case "string_list":
      return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
    case "int":
      return typeof v === "number" ? String(v) : "";
    default:
      return typeof v === "string" ? v : "";
  }
}

/**
 * The API value of a form value: null removes the attribute (an empty text, an empty
 * list, a false bool that wasn't set), a number for an int. "invalid" when an int isn't one.
 */
export function attrValue(type: AttributeType, v: AttrInput): string | number | boolean | string[] | null | "invalid" {
  switch (type) {
    case "bool":
      return v === true ? true : null;
    case "string_list":
      return Array.isArray(v) && v.length ? v : null;
    case "int": {
      const s = typeof v === "string" ? v.trim() : "";
      if (!s) return null;
      return /^-?\d+$/.test(s) && Number.isSafeInteger(Number(s)) ? Number(s) : "invalid";
    }
    default: {
      const s = typeof v === "string" ? v.trim() : "";
      return s ? s : null;
    }
  }
}

/** Whether two form values are the same (to send only what changed). */
export function sameInput(a: AttrInput, b: AttrInput): boolean {
  if (Array.isArray(a) || Array.isArray(b)) return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => x === b[i]);
  return a === b;
}

/** A slug from a name ("Acme Corp." -> "acme-corp"), for a new organization. */
export function slugify(name: string): string {
  return name
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}

/** A role assignment's target ("", "client:<id>", "resource:<url>") as the API's client_id and resource. */
export function roleTarget(target?: string): { client_id: string; resource: string } {
  if (target?.startsWith("client:")) return { client_id: target.slice(7), resource: "" };
  if (target?.startsWith("resource:")) return { client_id: "", resource: target.slice(9) };
  return { client_id: "", resource: "" };
}

/** A short device name from a user agent: the browser and the system, when they can be told. */
export function deviceOf(ua: string): string {
  if (!ua) return "";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "";
  const s = [browser, os].filter(Boolean).join(" · ");
  return s || (ua.length > 40 ? ua.slice(0, 40) + "…" : ua);
}
