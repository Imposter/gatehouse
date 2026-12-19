// The Operations pages' pure parts: audit filters in the URL, durations, and reading the
// settings YAML into sections and facts. No imports, so the tests run this as it is.

// ---- audit filters ------------------------------------------------------------------------

/** The audit log's filters, as the hash query holds them ("" for unset). since/until are YYYY-MM-DD. */
export type AuditFilters = {
  event: string;
  user_id: string;
  client_id: string;
  ip: string;
  since: string;
  until: string;
};

export const noAuditFilters: AuditFilters = { event: "", user_id: "", client_id: "", ip: "", since: "", until: "" };

const dateRe = /^\d{4}-\d{2}-\d{2}$/;

/** The filters in a route's query; anything else in it is ignored, and a malformed date dropped. */
export function auditFiltersFrom(query: Record<string, string>): AuditFilters {
  const f: AuditFilters = { ...noAuditFilters };
  for (const k of Object.keys(f) as (keyof AuditFilters)[]) f[k] = (query[k] ?? "").trim();
  if (!dateRe.test(f.since)) f.since = "";
  if (!dateRe.test(f.until)) f.until = "";
  return f;
}

/** The query for a set of filters: only the ones that are set (for linkWith). */
export function auditQuery(f: AuditFilters): Record<string, string | undefined> {
  const q: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(f)) q[k] = v.trim() || undefined;
  return q;
}

/** Whether any filter is set. */
export const anyAuditFilter = (f: AuditFilters) => Object.values(f).some((v) => v !== "");

/** Local midnight at the start of a YYYY-MM-DD day, in unix seconds (undefined for none). */
export function dayStart(day: string): number | undefined {
  if (!dateRe.test(day)) return undefined;
  const [y, m, d] = day.split("-").map(Number);
  const t = new Date(y, m - 1, d).getTime();
  return Number.isNaN(t) ? undefined : Math.floor(t / 1000);
}

/** The API's since/until for the filters: since from the day's start, until through the day's end. */
export function auditRange(f: AuditFilters): { since?: number; until?: number } {
  const since = dayStart(f.since);
  const u = dayStart(f.until);
  // The end of the "until" day: the next day's midnight (a DST day is still one calendar day).
  let until: number | undefined;
  if (u !== undefined) {
    const d = new Date(u * 1000);
    until = Math.floor(new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1).getTime() / 1000);
  }
  return { since, until };
}

// ---- durations ----------------------------------------------------------------------------

/** A duration in its largest whole unit, for "{n} min": seconds below 2 minutes, then minutes, hours, days. */
export function durationParts(seconds: number): { n: number; unit: "s" | "min" | "h" | "d" } {
  const s = Math.max(0, Math.round(seconds));
  if (s < 120) return { n: s, unit: "s" };
  if (s < 2 * 3600) return { n: Math.round(s / 60), unit: "min" };
  if (s < 2 * 86400) return { n: Math.round(s / 3600), unit: "h" };
  return { n: Math.round(s / 86400), unit: "d" };
}

/** Whether two unix times fall on the same local day. */
export function sameDay(a: number, b: number): boolean {
  const x = new Date(a * 1000);
  const y = new Date(b * 1000);
  return x.getFullYear() === y.getFullYear() && x.getMonth() === y.getMonth() && x.getDate() === y.getDate();
}

// ---- settings YAML ------------------------------------------------------------------------

/** A YAML value as the settings view reads it: a scalar (as text), a list or a mapping. */
export type YamlValue = string | YamlValue[] | YamlMap;
export interface YamlMap {
  [key: string]: YamlValue;
}

/** One top-level setting: its key and its lines of YAML, as the server wrote them. */
export interface YamlBlock {
  key: string;
  yaml: string;
}

/** Splits a YAML document into its top-level settings, in order. */
export function topLevelBlocks(doc: string): YamlBlock[] {
  const out: YamlBlock[] = [];
  for (const line of doc.replace(/\r\n/g, "\n").split("\n")) {
    const m = /^([A-Za-z0-9_.-]+):(?:\s|$)/.exec(line);
    if (m) out.push({ key: m[1], yaml: line });
    else if (out.length && line.trim() !== "") out[out.length - 1].yaml += "\n" + line;
  }
  return out;
}

/** The value text of a scalar: quotes taken off, flow-style empties kept as "[]" and "{}". */
function scalar(raw: string): string {
  const s = raw.trim();
  if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") return s.slice(1, -1).replace(/''/g, "'");
  if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
    try {
      return JSON.parse(s) as string;
    } catch {
      return s.slice(1, -1);
    }
  }
  return s;
}

interface Line {
  indent: number;
  text: string;
}

/**
 * Parses the block-style YAML the server writes (yaml.v3: mappings, "- " lists, plain and
 * quoted scalars, "[]" and "{}", and "|" block text). Not a general YAML parser: the view
 * always offers the YAML itself as well.
 */
export function parseYaml(doc: string): YamlValue {
  const lines: Line[] = doc
    .replace(/\r\n/g, "\n")
    .split("\n")
    .filter((l) => l.trim() !== "" && !l.trim().startsWith("#"))
    .map((l) => ({ indent: l.length - l.trimStart().length, text: l.trim() }));
  let i = 0;

  // Block text ("key: |"): the more-indented lines that follow.
  const blockText = (parent: number): string => {
    const parts: string[] = [];
    while (i < lines.length && lines[i].indent > parent) parts.push(lines[i++].text);
    return parts.join("\n");
  };

  // The value after "key:" on a line, with the lines below it at a deeper indent.
  const valueAfter = (rest: string, indent: number): YamlValue => {
    if (rest === "|" || rest === "|-" || rest === ">" || rest === ">-") return blockText(indent);
    if (rest !== "") return scalar(rest);
    if (i < lines.length && (lines[i].indent > indent || (lines[i].indent === indent && lines[i].text.startsWith("- ")))) return node(lines[i].indent);
    return "";
  };

  // A mapping entry "key: rest" into m, at indent.
  const entry = (m: YamlMap, text: string, indent: number) => {
    const k = /^("[^"]*"|'[^']*'|[^:]+?):(?:\s+(.*))?$/.exec(text);
    if (!k) return;
    m[scalar(k[1])] = valueAfter((k[2] ?? "").trim(), indent);
  };

  const node = (indent: number): YamlValue => {
    if (lines[i].text.startsWith("- ") || lines[i].text === "-") {
      const list: YamlValue[] = [];
      while (i < lines.length && lines[i].indent === indent && (lines[i].text.startsWith("- ") || lines[i].text === "-")) {
        const rest = lines[i].text.slice(1).trim();
        i++;
        const itemIndent = indent + 2;
        if (/^("[^"]*"|'[^']*'|[^:'"[{]+?):(\s|$)/.test(rest)) {
          // A mapping item: "- key: value", then its other keys at the item's indent.
          const m: YamlMap = {};
          entry(m, rest, itemIndent);
          while (i < lines.length && lines[i].indent === itemIndent && !lines[i].text.startsWith("- ")) {
            const text = lines[i].text;
            i++;
            entry(m, text, itemIndent);
          }
          list.push(m);
        } else if (rest === "") {
          list.push(i < lines.length && lines[i].indent > indent ? node(lines[i].indent) : "");
        } else {
          list.push(scalar(rest));
        }
      }
      return list;
    }
    const m: YamlMap = {};
    while (i < lines.length && lines[i].indent === indent && !lines[i].text.startsWith("- ")) {
      const text = lines[i].text;
      i++;
      entry(m, text, indent);
    }
    return m;
  };

  if (!lines.length) return {};
  const out = node(lines[0].indent);
  return out;
}

/** The settings view's sections, in order, and the top-level keys each holds. */
export const settingsSections: { id: string; keys: string[] }[] = [
  { id: "sign_in", keys: ["local", "account", "upstreams", "passkeys", "mfa", "acr", "captcha", "terms"] },
  { id: "security", keys: ["passwords", "lockout", "signing", "tokens", "rate_limits", "trusted_proxies", "secret_key_file"] },
  { id: "messaging", keys: ["smtp", "sendgrid", "twilio_email", "sms"] },
  { id: "apps", keys: ["clients", "resources", "roles", "par", "dpop", "mtls", "cimd", "dcr"] },
  { id: "directory", keys: ["attributes", "groups", "organizations", "ldap", "scim", "saml", "saml_service_providers"] },
  { id: "operations", keys: ["admin", "webhooks", "telemetry", "metrics", "redis"] },
  { id: "server", keys: ["issuer", "listen", "data_dir", "database", "ui", "i18n"] },
];

/** Every top-level key the view names, in its order: each has a title and a description. */
export const settingKeys = settingsSections.flatMap((s) => s.keys);

/** The section a top-level key belongs to; keys the view doesn't know go to "other". */
export function sectionOfKey(key: string): string {
  return settingsSections.find((s) => s.keys.includes(key))?.id ?? "other";
}

/** The redaction marker the server writes for a secret. */
export const redacted = "[redacted]";

/** How many secrets a YAML document has redacted. */
export const redactedCount = (doc: string) => doc.split(redacted).length - 1;

/** One readable setting: its dotted path ("lockout.max_failures") and its value as text. */
export interface SettingFact {
  path: string;
  value: string;
  secret?: boolean;
}

const isEmpty = (v: YamlValue) => v === "" || v === "null" || v === "[]" || v === "{}" || (Array.isArray(v) && v.length === 0) || (typeof v === "object" && !Array.isArray(v) && Object.keys(v).length === 0);

/** Values that mean "off" in the effective configuration (defaults the file didn't set). */
const offValues = new Set(["false", "0", "0s"]);

/**
 * The settings in a value that are set, flattened to dotted paths: a list of scalars becomes
 * one comma-separated fact; empty values ("", [], {}, null) are left out, and with skipOff
 * the ones that are off (false, 0, 0s) too. Lists of mappings are left out (the view shows
 * each item on its own).
 */
export function flatFacts(v: YamlValue, prefix = "", skipOff = false): SettingFact[] {
  if (typeof v === "string") return isEmpty(v) || (skipOff && offValues.has(v)) ? [] : [v === redacted ? { path: prefix, value: v, secret: true } : { path: prefix, value: v }];
  if (Array.isArray(v)) {
    if (v.length === 0) return [];
    if (v.every((x) => typeof x === "string")) return [{ path: prefix, value: (v as string[]).join(", ") }];
    return [];
  }
  const out: SettingFact[] = [];
  for (const [k, x] of Object.entries(v)) {
    if (isEmpty(x)) continue;
    out.push(...flatFacts(x, prefix ? `${prefix}.${k}` : k, skipOff));
  }
  return out;
}

/** What names a list item (an upstream's id, a client's client_id, a resource's url). */
export function itemName(m: YamlMap, index: number): string {
  for (const k of ["id", "client_id", "name", "url", "entity_id"]) {
    const v = m[k];
    if (typeof v === "string" && v !== "") return v;
  }
  return `#${index + 1}`;
}

/** Whether a fact matches a search (key or value, case-insensitive). */
export function factMatches(f: SettingFact, q: string): boolean {
  const s = q.trim().toLowerCase();
  return !s || f.path.toLowerCase().includes(s) || f.value.toLowerCase().includes(s);
}

// ---- editable settings ----------------------------------------------------------------------

/** What a setting's badge says about where the realm's value comes from. */
export type SettingOrigin = "realm" | "inherited" | "server" | "file" | "default";

/** Where the realm's value of a setting comes from, as the badge says it. */
export function settingOrigin(s: { source: string; scope: string }, multi: boolean): SettingOrigin {
  if (s.source === "default") return "default";
  if (s.source === "realm") return "realm";
  if (!multi) return "file";
  return s.scope === "server" ? "server" : "inherited";
}

/** Where a change to a setting goes by default, and whether the admin may choose. */
export function settingTarget(s: { source: string; scope: string }, multi: boolean): { at: "top" | "realm"; choose: boolean } {
  if (!multi || s.scope === "server") return { at: "top", choose: false };
  if (s.scope === "realm") return { at: "realm", choose: false };
  return { at: s.source === "top" ? "top" : "realm", choose: true };
}

/** The file's YAML for a setting at a level: what the editor starts from. */
export function settingText(s: { realm_yaml?: string; top_yaml?: string }, at: "top" | "realm"): string {
  return (at === "realm" ? s.realm_yaml : s.top_yaml) ?? "";
}

/** A diff line's kind, for its colour: added, removed, a hunk header, the file names, or context. */
export function diffLineKind(line: string): "add" | "remove" | "hunk" | "file" | "context" {
  if (line.startsWith("+++") || line.startsWith("---")) return "file";
  if (line.startsWith("@@")) return "hunk";
  if (line.startsWith("+")) return "add";
  if (line.startsWith("-")) return "remove";
  return "context";
}
