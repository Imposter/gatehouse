// The Applications forms' logic: what kind of app a client is, the defaults each kind starts
// with, the checks the server makes on a definition (internal/config: finishClient,
// finishClientAuth, finishBackchannel, finishResource, roles), what changed, and the list
// filters. Pure, with type imports only, so `npm test` runs it as it is.
//
// The checks name the field and a message key (admin.apps.err.*), so each message shows
// under its field before the server is asked; the server stays the judge (its
// invalid_definition text shows by the save bar).

import type { AccessRule, ClientSpec, ResourceSpec, RoleSpec } from "../api/apps";

export const GRANT = {
  code: "authorization_code",
  refresh: "refresh_token",
  credentials: "client_credentials",
  exchange: "urn:ietf:params:oauth:grant-type:token-exchange",
  device: "urn:ietf:params:oauth:grant-type:device_code",
  ciba: "urn:openid:params:grant-type:ciba",
} as const;

/** The grant types in the order the form lists them, with their short names. */
export const GRANTS: { value: string; short: string }[] = [
  { value: GRANT.code, short: "code" },
  { value: GRANT.refresh, short: "refresh" },
  { value: GRANT.credentials, short: "credentials" },
  { value: GRANT.device, short: "device" },
  { value: GRANT.exchange, short: "exchange" },
  { value: GRANT.ciba, short: "ciba" },
];

/** A client without grant_types has these. */
export const DEFAULT_GRANTS = [GRANT.code, GRANT.refresh];

export const AUTH_METHODS = ["client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth", "none"] as const;
export type AuthMethod = (typeof AUTH_METHODS)[number];

/** The certificate identity fields of a tls_client_auth client: exactly one is set. */
export const TLS_FIELDS = ["tls_client_auth_subject_dn", "tls_client_auth_san_dns", "tls_client_auth_san_uri", "tls_client_auth_san_ip", "tls_client_auth_san_email"] as const;
export type TLSField = (typeof TLS_FIELDS)[number];

/** The scopes every client may ask for. */
export const STANDARD_SCOPES = ["openid", "profile", "email", "roles", "offline_access", "groups", "organization"];

/** The client's grant types: as listed, or the defaults when the definition has none. */
export const grantsOf = (s: ClientSpec): string[] => s.grant_types ?? DEFAULT_GRANTS;
const has = (s: ClientSpec, g: string) => grantsOf(s).includes(g);

/** The keys a client authenticates or signs request objects with: inline or by URL. */
const hasKeys = (s: ClientSpec) => !!s.jwks || !!s.jwks_uri?.trim();

const tlsSet = (s: ClientSpec) => TLS_FIELDS.filter((f) => !!s[f]?.trim());

/**
 * How the client authenticates, as the server works it out when the method isn't set: a
 * secret (only a configured client can have one without naming the method), a certificate
 * identity, keys, or nothing.
 */
export function authMethodOf(s: ClientSpec, hasSecret = false): string {
  if (s.token_endpoint_auth_method) return s.token_endpoint_auth_method;
  if (hasSecret) return "client_secret_basic";
  if (tlsSet(s).length) return "tls_client_auth";
  if (hasKeys(s)) return "private_key_jwt";
  return "none";
}

export type ClientKind = "web" | "public" | "service" | "device";

/** What kind of app a client is, from its grants and how it authenticates. */
export function clientKind(s: ClientSpec, hasSecret = false): ClientKind {
  const signsIn = has(s, GRANT.code) || has(s, GRANT.ciba);
  if (!signsIn && has(s, GRANT.device)) return "device";
  if (!signsIn && !has(s, GRANT.device)) return "service";
  return authMethodOf(s, hasSecret) === "none" ? "public" : "web";
}

/** What choosing a kind sets: its grants and authentication method. */
export function applyKind(s: ClientSpec, kind: ClientKind): ClientSpec {
  switch (kind) {
    case "web":
      return { ...s, grant_types: [GRANT.code, GRANT.refresh], token_endpoint_auth_method: "client_secret_basic" };
    case "public":
      return { ...s, grant_types: [GRANT.code, GRANT.refresh], token_endpoint_auth_method: "none", tls_client_certificate_bound_access_tokens: undefined, pkce: undefined };
    case "service":
      return {
        ...s,
        grant_types: [GRANT.credentials],
        token_endpoint_auth_method: s.token_endpoint_auth_method && s.token_endpoint_auth_method !== "none" ? s.token_endpoint_auth_method : "client_secret_basic",
        redirect_uris: undefined,
        post_logout_redirect_uris: undefined,
        first_party: undefined,
        in_app_sign_in: undefined,
        passkey_origins: undefined,
        attestation: undefined,
        require_pushed_authorization_requests: undefined,
        pkce: undefined,
        backchannel_logout_uri: undefined,
        backchannel_logout_session_required: undefined,
      };
    case "device":
      return {
        ...s,
        grant_types: [GRANT.device, GRANT.refresh],
        token_endpoint_auth_method: "none",
        redirect_uris: undefined,
        post_logout_redirect_uris: undefined,
        in_app_sign_in: undefined,
        passkey_origins: undefined,
        attestation: undefined,
        require_pushed_authorization_requests: undefined,
        pkce: undefined,
        backchannel_logout_uri: undefined,
        backchannel_logout_session_required: undefined,
      };
  }
}

/** A new client's definition. */
export function newClient(kind: ClientKind = "web"): ClientSpec {
  return applyKind({ client_id: "", name: "", redirect_uris: kind === "web" || kind === "public" ? [""] : undefined, access: { any_user: true } }, kind);
}

/** A field's problem: a message key under admin.apps.err, with its placeholders. */
export interface Problem {
  key: string;
  vars?: Record<string, string>;
}

/** Problems by field ("redirect_uris.1" for one row of a list). */
export type Problems = Record<string, Problem>;

const p = (key: string, vars?: Record<string, string>): Problem => ({ key, vars });

const loopback = (host: string) => {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "localhost" || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
};

function parseURL(raw: string): URL | undefined {
  try {
    return new URL(raw);
  } catch {
    return undefined;
  }
}

/** config.ValidateRedirectURI: https, http on loopback, or a reverse-domain custom scheme; no fragment. */
export function redirectURIProblem(raw: string): Problem | undefined {
  const v = raw.trim();
  if (!v) return p("empty");
  const u = parseURL(v);
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(v)?.[1]?.toLowerCase();
  if (!u || !scheme) return p("not_absolute");
  if (v.includes("#")) return p("fragment");
  switch (scheme) {
    case "https":
      if (!u.host) return p("no_host");
      if (v.split("/")[2]?.includes("*") || u.username || u.password) return p("wildcard");
      return undefined;
    case "http":
      return loopback(u.hostname) ? undefined : p("http_loopback");
    default:
      return scheme.includes(".") ? undefined : p("custom_scheme");
  }
}

/** An https URL (http only on loopback): back-channel logout and CIBA notification endpoints, resource URLs. */
export function httpsURLProblem(raw: string): Problem | undefined {
  const v = raw.trim();
  const u = parseURL(v);
  if (!u || (u.protocol !== "https:" && u.protocol !== "http:") || !u.host) return p("not_url");
  if (u.protocol === "http:" && !loopback(u.hostname)) return p("https");
  if (u.username || u.password || u.hash || v.includes("#")) return p("url_extra");
  return undefined;
}

/** A resource's URL: absolute http(s), no userinfo, query or fragment; https unless loopback. */
export function resourceURLProblem(raw: string): Problem | undefined {
  const v = raw.trim();
  if (!v) return p("required");
  const u = parseURL(v);
  if (!u || (u.protocol !== "https:" && u.protocol !== "http:") || !u.host) return p("not_url");
  if (u.username || u.password || u.search || v.includes("?") || v.includes("#")) return p("resource_url_extra");
  if (u.protocol === "http:" && !loopback(u.hostname)) return p("https");
  return undefined;
}

export const CLIENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const ROLE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
export const GROUP_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const USER_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+$/;
const DOMAIN_RE = /^@?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

export type AccessMode = "any" | "listed" | "none";

/** Whether a rule lets everyone in, names people, or is missing (or empty). */
export function accessMode(a?: AccessRule): AccessMode {
  if (!a) return "none";
  if (a.any_user) return "any";
  return (a.emails?.length || a.subjects?.length || a.domains?.length || a.groups?.length) ? "listed" : "none";
}

/** The rule's lists' problems, as config.Access.normalize finds them. */
function accessProblems(a: AccessRule | undefined, out: Problems, prefix = "access") {
  if (!a || a.any_user) return;
  const bad = (list: string[] | undefined, ok: (v: string) => boolean) => list?.find((v) => !ok(v));
  const sub = bad(a.subjects, (v) => v.includes(":") || (USER_ID_RE.test(v) && v.replace(/[0-9]/g, "") !== ""));
  if (sub !== undefined) out[`${prefix}.subjects`] = p("subject", { value: sub });
  const g = bad(a.groups, (v) => GROUP_NAME_RE.test(v));
  if (g !== undefined) out[`${prefix}.groups`] = p("group", { value: g });
  const e = bad(a.emails, (v) => EMAIL_RE.test(v.trim()));
  if (e !== undefined) out[`${prefix}.emails`] = p("email", { value: e });
  const d = bad(a.domains, (v) => DOMAIN_RE.test(v.trim()));
  if (d !== undefined) out[`${prefix}.domains`] = p("domain", { value: d });
}

/**
 * A client definition's problems, by field. create: the client ID is being chosen (it is
 * fixed afterwards). hasSecret: a configured client with a secret (runtime ones name their
 * method).
 */
export function clientProblems(s: ClientSpec, opts: { create?: boolean; hasSecret?: boolean } = {}): Problems {
  const out: Problems = {};
  const id = s.client_id?.trim() ?? "";
  if (opts.create) {
    if (!id) out.client_id = p("required");
    else if (id.includes("://")) out.client_id = p("client_id_url");
    else if (!CLIENT_ID_RE.test(id)) out.client_id = p("client_id");
  }
  const grants = grantsOf(s);
  const g = (x: string) => grants.includes(x);
  const m = authMethodOf(s, opts.hasSecret);
  const confidential = m !== "none";
  if (new Set(grants).size !== grants.length) out.grant_types = p("grant_twice");
  else if (g(GRANT.refresh) && !g(GRANT.code) && !g(GRANT.device) && !g(GRANT.ciba)) out.grant_types = p("refresh_alone");
  else if (grants.length === 0) out.grant_types = p("no_grant");

  // Authentication.
  if ((m === "private_key_jwt" || m === "self_signed_tls_client_auth") && !hasKeys(s)) out.jwks_uri = p("needs_keys");
  if (s.jwks && s.jwks_uri?.trim()) out.jwks_uri = p("jwks_both");
  else if (s.jwks_uri?.trim()) {
    const u = parseURL(s.jwks_uri.trim());
    if (!u || u.protocol !== "https:" || !u.host || u.username || s.jwks_uri.includes("#")) out.jwks_uri = p("jwks_uri");
  }
  if (!out.jwks_uri && hasKeys(s) && m !== "private_key_jwt" && m !== "self_signed_tls_client_auth") out.jwks_uri = p("keys_for_method");
  const tls = tlsSet(s);
  if (m === "tls_client_auth" && tls.length !== 1) out.tls_identity = p(tls.length ? "tls_one" : "tls_needed");
  if (m !== "tls_client_auth" && tls.length) out.tls_identity = p("tls_for_method");
  if (m === "tls_client_auth" && s.tls_client_auth_san_ip?.trim() && !/^[0-9.]+$|:/.test(s.tls_client_auth_san_ip.trim())) out.tls_identity = p("tls_ip");
  if (s.tls_client_certificate_bound_access_tokens && !confidential) out.tls_client_certificate_bound_access_tokens = p("needs_confidential");
  if (g(GRANT.credentials) && !confidential) out.token_endpoint_auth_method = p("credentials_public");
  else if (g(GRANT.exchange) && !confidential) out.token_endpoint_auth_method = p("exchange_public");
  else if (g(GRANT.ciba) && !confidential) out.token_endpoint_auth_method = p("ciba_public");
  if (g(GRANT.credentials) && !s.resources?.length) out.resources = p("credentials_resources");

  // Sign-in.
  const redirects = s.redirect_uris ?? [];
  const logouts = s.post_logout_redirect_uris ?? [];
  if (g(GRANT.code)) {
    if (!redirects.some((r) => r.trim())) out.redirect_uris = p("redirect_required");
    redirects.forEach((r, i) => {
      const e = redirectURIProblem(r);
      if (e) out[`redirect_uris.${i}`] = e;
    });
    logouts.forEach((r, i) => {
      const e = redirectURIProblem(r);
      if (e) out[`post_logout_redirect_uris.${i}`] = e;
    });
  } else if (redirects.length || logouts.length) {
    out.redirect_uris = p("redirect_needs_code");
  }
  if (s.first_party && !g(GRANT.code) && !g(GRANT.device)) out.first_party = p("first_party");

  if (s.in_app_sign_in) {
    if (!g(GRANT.code)) out.in_app_sign_in = p("needs_code");
    else if (!s.first_party) out.in_app_sign_in = p("in_app_first_party");
    else if (s.require_signed_request_object) out.in_app_sign_in = p("in_app_signed");
    else if (s.backchannel_logout_session_required) out.in_app_sign_in = p("in_app_logout_session");
    // The server also checks that an https origin is the passkey domain's.
    (s.passkey_origins ?? []).forEach((o, i) => {
      if (!/^(https:\/\/[a-z0-9.-]+|android:apk-key-hash:[A-Za-z0-9_-]{43})$/.test(o.trim())) out[`passkey_origins.${i}`] = p("passkey_origin");
    });
    const a = s.attestation;
    if (a) {
      const rows = (field: "apple_app_ids" | "android_packages" | "android_certificates", ok: RegExp, key: string) =>
        (a[field] ?? []).forEach((v, i) => {
          if (!ok.test(v.trim())) out[`attestation.${field}.${i}`] = p(key);
        });
      rows("apple_app_ids", /^[A-Z0-9]{10}\.[A-Za-z0-9][A-Za-z0-9.-]*$/, "apple_app_id");
      rows("android_packages", /^[A-Za-z]\w*(\.[A-Za-z]\w*)+$/, "android_package");
      rows("android_certificates", /^([0-9A-Fa-f]{2}:?){31}[0-9A-Fa-f]{2}$/, "android_certificate");
      const some = (v?: string[]) => !!v?.some((x) => x.trim());
      const own = !!a.jwks_uri?.trim() || !!a.jwks;
      if (some(a.android_packages) !== some(a.android_certificates) || (!own && !some(a.apple_app_ids) && !some(a.android_packages))) out.attestation = p("attestation_source");
    }
  } else if (s.passkey_origins?.length || s.attestation) out.in_app_sign_in = p("needs_in_app");

  // Security.
  if (s.require_pushed_authorization_requests && !g(GRANT.code)) out.require_pushed_authorization_requests = p("needs_code");
  if (s.pkce && s.pkce !== "required" && s.pkce !== "optional") out.pkce = p("pkce_value");
  else if (s.pkce === "optional") {
    if (!confidential) out.pkce = p("needs_confidential");
    else if (!g(GRANT.code)) out.pkce = p("needs_code");
  }
  if (s.require_signed_request_object) {
    if (!hasKeys(s)) out.require_signed_request_object = p("needs_keys");
    else if (!g(GRANT.code) && !g(GRANT.ciba)) out.require_signed_request_object = p("needs_code_ciba");
  }

  // Logout.
  if (s.backchannel_logout_uri?.trim()) {
    if (!g(GRANT.code)) out.backchannel_logout_uri = p("needs_code");
    else {
      const e = httpsURLProblem(s.backchannel_logout_uri);
      if (e) out.backchannel_logout_uri = e;
    }
  } else if (s.backchannel_logout_session_required) out.backchannel_logout_session_required = p("needs_logout_uri");

  // CIBA.
  if (g(GRANT.ciba)) {
    const mode = s.backchannel_token_delivery_mode || "poll";
    if (mode !== "poll" && mode !== "ping") out.backchannel_token_delivery_mode = p("delivery_mode");
    if (mode === "ping") {
      if (!s.backchannel_client_notification_endpoint?.trim()) out.backchannel_client_notification_endpoint = p("required");
      else {
        const e = httpsURLProblem(s.backchannel_client_notification_endpoint);
        if (e) out.backchannel_client_notification_endpoint = e;
      }
    } else if (s.backchannel_client_notification_endpoint?.trim()) out.backchannel_client_notification_endpoint = p("ping_only");
  } else if (s.backchannel_token_delivery_mode || s.backchannel_client_notification_endpoint || s.ciba_require_recent_login || s.ciba_require_mfa) {
    out.backchannel_token_delivery_mode = p("needs_ciba");
  }

  // Token exchange.
  if (g(GRANT.exchange)) {
    if (!s.token_exchange?.from_clients?.length) out["token_exchange.from_clients"] = p("required");
    if (!s.token_exchange?.resources?.length) out["token_exchange.resources"] = p("required");
  } else if (s.token_exchange) out["token_exchange.from_clients"] = p("needs_exchange");

  // Access.
  const signsIn = g(GRANT.code) || g(GRANT.device) || g(GRANT.ciba);
  const mode = accessMode(s.access);
  if (signsIn && mode === "none") out.access = p(s.access ? "access_empty" : "access_required");
  else if (s.access && mode === "none") out.access = p("access_empty");
  accessProblems(s.access, out);

  // Advanced.
  if (s.groups_claim && s.groups_claim !== "names" && s.groups_claim !== "paths") out.groups_claim = p("groups_claim");
  if (s.organization) {
    if (s.organization !== "required" && s.organization !== "optional") out.organization = p("organization");
    else if (!g(GRANT.code) || g(GRANT.device) || g(GRANT.ciba)) out.organization = p("organization_code");
  }
  return out;
}

/** A resource definition's problems, by field. */
export function resourceProblems(s: ResourceSpec, opts: { create?: boolean } = {}): Problems {
  const out: Problems = {};
  if (opts.create) {
    const e = resourceURLProblem(s.url ?? "");
    if (e) out.url = e;
  }
  if (accessMode(s.access) === "none") out.access = p(s.access ? "access_empty" : "access_required");
  accessProblems(s.access, out);
  if (s.introspection) {
    const id = s.introspection.client_id?.trim() ?? "";
    if (!id) out["introspection.client_id"] = p("required");
    else if (id.includes("://")) out["introspection.client_id"] = p("client_id_url");
  }
  return out;
}

/** A role definition's problems, by field. name: the new role's name (create only). */
export function roleProblems(s: RoleSpec, opts: { create?: boolean; name?: string; self?: string } = {}): Problems {
  const out: Problems = {};
  if (opts.create) {
    const n = opts.name?.trim() ?? "";
    if (!n) out.name = p("required");
    else if (!ROLE_NAME_RE.test(n)) out.name = p("role_name");
  }
  accessProblems(s, out, "rule");
  const self = opts.create ? opts.name?.trim() : opts.self;
  if (self && s.includes?.includes(self)) out.includes = p("includes_self");
  return out;
}

/** The problems that belong to a section, for SectionNav's counts: fields by section. */
export function countBySection(problems: Problems, sections: Record<string, string[]>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [sec, fields] of Object.entries(sections)) {
    out[sec] = Object.keys(problems).filter((k) => fields.some((f) => k === f || k.startsWith(f + "."))).length;
  }
  return out;
}

/** Values that mean "not set" in a setting the form owns. */
const isEmpty = (v: unknown) =>
  v === undefined ||
  v === null ||
  v === "" ||
  v === false ||
  (Array.isArray(v) && v.length === 0) ||
  (typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length === 0);

/** The objects whose members the form sets one by one (the rest is passed on as it is). */
const formObjects = ["access", "token_exchange", "introspection", "attestation"];

/**
 * A definition as it is sent: blank rows of lists trimmed away, and the settings the form
 * owns (top-level ones, and those of access, token_exchange, introspection and attestation) left out
 * when empty (empty strings and lists, false, empty objects), as the server's own JSON
 * leaves them out. Anything deeper (a client's roles, claim constants) is kept as it is. An
 * access rule is kept even when empty, so the checks say what is missing.
 */
export function clean<T extends object>(spec: T): T {
  const strip = (o: Record<string, unknown>, top: boolean) => {
    const out: Record<string, unknown> = {};
    for (const [k, raw] of Object.entries(o)) {
      let v = raw;
      if (Array.isArray(v)) v = v.map((x) => (typeof x === "string" ? x.trim() : x)).filter((x) => x !== "");
      else if (typeof v === "string") v = v.trim();
      else if (top && formObjects.includes(k) && v && typeof v === "object") v = strip(v as Record<string, unknown>, false);
      if (!isEmpty(v) || (top && k === "access" && v !== undefined && v !== null)) out[k] = v;
    }
    return out;
  };
  return strip(spec as Record<string, unknown>, true) as T;
}

const canon = (v: unknown): string => JSON.stringify(v, (_, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x));

/** The top-level settings that differ between two definitions (after clean()). */
export function changedKeys(a: object, b: object): string[] {
  const x = clean(a) as Record<string, unknown>;
  const y = clean(b) as Record<string, unknown>;
  const keys = Array.from(new Set([...Object.keys(x), ...Object.keys(y)])).sort();
  return keys.filter((k) => canon(x[k]) !== canon(y[k]));
}

/** The clients list's filters, as they are kept in the hash (#/clients?q=&source=). */
export type ClientFilters = {
  q: string;
  /** "all", "database", "config" or "problems". */
  source: string;
};

export const clientFilterDefaults: ClientFilters = { q: "", source: "all" };

/** Filters from the hash's query; unknown values fall back to the defaults. */
export function filtersFromQuery(q: Record<string, string>): ClientFilters {
  const source = ["all", "database", "config", "problems"].includes(q.source ?? "") ? q.source : "all";
  return { q: q.q ?? "", source };
}

/** The hash query for filters: only what differs from the defaults. */
export function queryFromFilters(f: ClientFilters): Record<string, string | undefined> {
  return { q: f.q.trim() || undefined, source: f.source === "all" ? undefined : f.source };
}

/** One row of an entity list, as the filters see it. */
export interface FilterRow {
  /** The ID (client_id, resource URL, role name) and the display name. */
  id: string;
  name?: string;
  source: string;
  problem?: string;
}

/** Whether a row passes the filters: the search matches part of the ID or the name. */
export function matchesFilters(r: FilterRow, f: ClientFilters): boolean {
  const q = f.q.trim().toLowerCase();
  if (q && !r.id.toLowerCase().includes(q) && !(r.name ?? "").toLowerCase().includes(q)) return false;
  switch (f.source) {
    case "database":
    case "config":
      return r.source === f.source;
    case "problems":
      return !!r.problem;
    default:
      return true;
  }
}

/** The short names of a client's grant types, in the form's order (unknown ones last, as they are). */
export function grantShorts(s: ClientSpec): string[] {
  const gs = grantsOf(s);
  return [...GRANTS.filter((x) => gs.includes(x.value)).map((x) => x.short), ...gs.filter((x) => !GRANTS.some((y) => y.value === x))];
}

/** Parses the JSON view's text into a definition: an object, or an error. */
export function parseSpec<T extends object>(text: string): { spec?: T; error?: string } {
  try {
    const v: unknown = JSON.parse(text);
    if (!v || typeof v !== "object" || Array.isArray(v)) return { error: "not_object" };
    return { spec: v as T };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

// ---- problem summaries ----------------------------------------------------------------------

/** The client editor's sections and the fields in each (for SectionNav counts and summaries). */
export const CLIENT_SECTIONS: Record<string, string[]> = {
  general: ["client_id", "name", "theme", "first_party", "in_app_sign_in", "passkey_origins", "attestation"],
  signin: ["redirect_uris", "post_logout_redirect_uris"],
  tokens: ["grant_types", "token_endpoint_auth_method", "jwks_uri", "tls_identity", "scopes", "resources"],
  security: ["require_pushed_authorization_requests", "pkce", "require_signed_request_object", "dpop_bound_access_tokens", "tls_client_certificate_bound_access_tokens", "signing_alg", "require_acr"],
  logout: ["backchannel_logout_uri", "backchannel_logout_session_required"],
  access: ["access"],
  advanced: ["groups_claim", "organization", "backchannel_token_delivery_mode", "backchannel_client_notification_endpoint", "token_exchange"],
};

export const RESOURCE_SECTIONS: Record<string, string[]> = {
  general: ["url", "name", "theme"],
  tokens: ["scopes", "signing_alg", "require_acr"],
  introspection: ["introspection"],
  access: ["access"],
};

export const ROLE_SECTIONS: Record<string, string[]> = { general: ["name"], members: ["rule"], includes: ["includes"] };

/**
 * Why a definition is left out, as a short sentence: a message key under
 * admin.apps.problem, with its placeholders. n: a row number (from 1); section: a section
 * ID whose label the sentence names.
 */
export interface ProblemSummary {
  key: string;
  n?: number;
  section?: string;
}

/** What the server says that the form's checks can't know (themes, other definitions, server settings). */
const serverPatterns: [RegExp, string][] = [
  [/\btheme \S+ is not defined/, "theme"],
  [/is defined in the config file/, "config_name"],
  [/includes "[^"]*", which is not defined/, "role_missing"],
  [/include each other in a cycle/, "cycle"],
  [/\bmtls\./, "mtls"],
  [/organizations\.enabled/, "organizations"],
  [/is not a configured client|is not configured|not in the client's resources/, "exchange_targets"],
];

/**
 * A short sentence for why a definition isn't in use ("Redirect URI 2 must use https"), from
 * the server's raw problem and the form's own checks of the definition (local: its
 * clientProblems, resourceProblems or roleProblems). The raw text stays available for a
 * title or a details line.
 */
export function problemSummary(raw: string, local: Problems, sections: Record<string, string[]>): ProblemSummary {
  for (const [re, key] of serverPatterns) if (re.test(raw)) return { key };
  const first = Object.entries(local)[0];
  if (!first) return { key: "other" };
  const [field, prob] = first;
  const row = /^(redirect_uris|post_logout_redirect_uris)\.(\d+)$/.exec(field);
  if (row) {
    const n = Number(row[2]) + 1;
    if (row[1] === "post_logout_redirect_uris") return { key: "logout_uri", n };
    return { key: prob.key === "http_loopback" ? "redirect_https" : "redirect_uri", n };
  }
  if (prob.key === "redirect_required") return { key: "redirect_required" };
  if (prob.key === "needs_keys") return { key: "keys" };
  if (prob.key === "needs_confidential" || prob.key.endsWith("_public")) return { key: "confidential" };
  if (prob.key === "credentials_resources") return { key: "resources" };
  if (prob.key === "access_required" || prob.key === "access_empty") return { key: "access" };
  if (field === "grant_types") return { key: "grants" };
  const top = field.split(".")[0];
  const section = Object.entries(sections).find(([, fields]) => fields.includes(top))?.[0];
  return section ? { key: "section", section } : { key: "other" };
}
