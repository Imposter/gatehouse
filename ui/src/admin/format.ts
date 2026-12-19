// The console's display helpers: dates for one-line table cells, result counts, and human
// labels for the raw values several screens show (auth methods, grant types, client types,
// sources, statuses, SAML NameID formats). Pure, with no imports, so `npm test` runs it as
// it is. Audit event names have their own module (events.ts: eventLabel, eventTone), which
// the components' EventBadge uses. The React side (useFormat, WhenCell, ActorLine,
// EventBadge) is in components/Format.tsx.
//
// Every label lookup falls back to the raw value, never to a message key.

/** The console's t(), or anything shaped like it. */
export type Translate = (key: string, vars?: Record<string, string>) => string;

// ---- dates ----------------------------------------------------------------------------------

/** A date for a table cell: `short` fits one line, `full` goes in its title. */
export interface When {
  short: string;
  full: string;
}

const formats = new Map<string, Intl.DateTimeFormat>();

function dtf(locale: string, kind: "time" | "monthDayTime" | "date" | "full"): Intl.DateTimeFormat {
  const id = `${locale}|${kind}`;
  let f = formats.get(id);
  if (!f) {
    const o: Intl.DateTimeFormatOptions =
      kind === "time"
        ? { timeStyle: "short" }
        : kind === "monthDayTime"
          ? { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }
          : kind === "date"
            ? { year: "numeric", month: "short", day: "numeric" }
            : { dateStyle: "full", timeStyle: "medium" };
    try {
      f = new Intl.DateTimeFormat(locale, o);
    } catch {
      f = new Intl.DateTimeFormat("en", o);
    }
    formats.set(id, f);
  }
  return f;
}

/**
 * A unix time (seconds) as one compact line: today the time ("21:51", "9:51 PM"), this year
 * the day and time ("Dec 17, 21:51"), older the date ("Dec 17, 2025"); full is the whole date
 * and time. Calendar days are the browser's. No time (0 or undefined): "—" both.
 */
/** Same rule as fmt.short in ui/src/i18n.ts (sign-in pages): today the time, this year the day and time, else the date. */
export function when(unix: number | undefined, locale: string, now: number = Date.now() / 1000): When {
  if (!unix) return { short: "—", full: "—" };
  const d = new Date(unix * 1000);
  const n = new Date(now * 1000);
  const sameYear = d.getFullYear() === n.getFullYear();
  const today = sameYear && d.getMonth() === n.getMonth() && d.getDate() === n.getDate();
  const short = dtf(locale, today ? "time" : sameYear ? "monthDayTime" : "date").format(d);
  return { short, full: dtf(locale, "full").format(d) };
}

// ---- counts ---------------------------------------------------------------------------------

/** The things a list counts; each is a plural message admin.count.<noun> ("6 clients"). */
export type CountNoun =
  | "users"
  | "features"
  | "groups"
  | "organizations"
  | "members"
  | "grants"
  | "clients"
  | "resources"
  | "roles"
  | "service_providers"
  | "sections"
  | "settings"
  | "events"
  | "webhooks"
  | "deliveries"
  | "directories"
  | "sessions"
  /** Notes after a count: "3 revoked or expired", "2 secrets redacted". */
  | "revoked"
  | "secrets_redacted";

const numbers = new Map<string, Intl.NumberFormat>();

/** A number in the page's language ("1,284", "1.284", "١٬٢٨٤"). */
export function formatNumber(n: number, locale: string): string {
  let f = numbers.get(locale);
  if (!f) {
    try {
      f = new Intl.NumberFormat(locale);
    } catch {
      f = new Intl.NumberFormat("en");
    }
    numbers.set(locale, f);
  }
  return f.format(n);
}

/** "6 clients", pluralized and with the number formatted for the language. */
export function countText(t: Translate, n: number, noun: CountNoun, locale: string): string {
  return t(`admin.count.${noun}`, { n: String(n), count: formatNumber(n, locale) });
}

// ---- labels ---------------------------------------------------------------------------------

/** admin.label.<group>.<id>, or the raw value when the catalogs don't name it. */
function label(t: Translate, group: string, id: string | undefined, raw: string): string {
  if (!id) return raw;
  const key = `admin.label.${group}.${id}`;
  const s = t(key);
  return s === key ? raw : s;
}

const plainId = (v: string) => (/^[a-z0-9_]+$/.test(v) ? v : undefined);

/** A token endpoint auth method: client_secret_basic -> "Secret (basic)". */
export function authMethodLabel(t: Translate, method: string): string {
  return label(t, "auth_method", plainId(method), method);
}

const grantIds: Record<string, string> = {
  "urn:ietf:params:oauth:grant-type:device_code": "device_code",
  "urn:ietf:params:oauth:grant-type:token-exchange": "token_exchange",
  "urn:openid:params:grant-type:ciba": "ciba",
  "urn:ietf:params:oauth:grant-type:jwt-bearer": "jwt_bearer",
};

/** A grant type: client_credentials -> "Client credentials", the device-code URN -> "Device code". */
export function grantTypeLabel(t: Translate, grant: string): string {
  return label(t, "grant_type", grantIds[grant] ?? plainId(grant), grant);
}

/** What kind of app a client is (appsForm's clientKind). */
export type ClientType = "web" | "public" | "service" | "device";

/** A client type: "Public app" for tables, "Public app (native or browser)" (long) for editors and tooltips. */
export function clientTypeLabel(t: Translate, kind: string, form: "short" | "long" = "short"): string {
  const id = plainId(kind);
  return label(t, "client_type", id && (form === "long" ? `${id}_long` : id), kind);
}

/** Where an entity is defined: config -> "Configuration file", database -> "Database". */
export function sourceLabel(t: Translate, source: string): string {
  return label(t, "source", plainId(source), source);
}

/** The badge tones (the components' Tone). */
export type StatusTone = "success" | "danger" | "warning" | "neutral" | "info" | "primary";

const statusTones: Record<string, StatusTone> = {
  active: "success",
  enabled: "success",
  delivered: "success",
  healthy: "success",
  disabled: "danger",
  failed: "danger",
  error: "danger",
  locked: "warning",
  unverified: "warning",
  expired: "warning",
  revoked: "neutral",
  pending: "neutral",
  invited: "info",
};

/** A status: active, disabled, locked, unverified, invited, pending, delivered, failed, revoked, expired, healthy, error. */
export function statusLabel(t: Translate, status: string): string {
  return label(t, "status", plainId(status), status);
}

/** The badge tone that goes with a status (neutral for one it doesn't know). */
export function statusTone(status: string): StatusTone {
  return statusTones[status] ?? "neutral";
}

const nameIdIds: Record<string, string> = {
  "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent": "persistent",
  "urn:oasis:names:tc:SAML:2.0:nameid-format:transient": "transient",
  "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress": "email",
  "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified": "unspecified",
  emailAddress: "email",
};

/** A SAML NameID format, short (persistent, email) or as a URN. */
export function nameIdLabel(t: Translate, format: string): string {
  return label(t, "name_id", nameIdIds[format] ?? plainId(format), format);
}

// ---- instances ------------------------------------------------------------------------------

/** A config file's SHA-256 (hex), short enough to tell instances' configurations apart. */
export function shortHash(hash: string): string {
  return hash.slice(0, 12);
}

/** Host names as a list in the language ("web-1, web-2 and web-3"). */
export function hostList(hosts: string[], locale: string): string {
  const named = hosts.filter((h) => h !== "");
  if (named.length === 0) return "?";
  try {
    return new Intl.ListFormat(locale, { type: "conjunction" }).format(named);
  } catch {
    return named.join(", ");
  }
}
