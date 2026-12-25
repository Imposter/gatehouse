import type { CaptchaSettings } from "./captcha";

// The JSON API Gatehouse serves for its UI. Every request is same-origin; state-changing
// ones carry the CSRF token from the matching GET in the X-CSRF-Token header.

/** The issuer's base path: everything before /ui/ (or the console's /admin/) in this page's path. */
export const basePath = (() => {
  const p = window.location.pathname;
  const i = p.lastIndexOf("/ui/");
  if (i >= 0) return p.slice(0, i);
  const a = p.lastIndexOf("/admin/");
  return a >= 0 ? p.slice(0, a) : "";
})();

/** Whether this page is the admin console (<issuer>/admin/). */
export const isConsole = window.location.pathname.endsWith("/admin/");

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public loginUrl?: string,
    /** The admin API's explanation, when it gives one (in English). */
    public description?: string,
  ) {
    super(code);
  }
}

/** An error response: an OAuth-style code, and where to sign in when the session is gone. */
interface ErrorBody {
  error?: string;
  login_url?: string;
  error_description?: string;
}

export async function request<T>(method: string, path: string, csrf?: string, body?: unknown): Promise<T> {
  // X-Gatehouse marks requests from this UI; a cross-site form can't send it.
  const headers: Record<string, string> = { Accept: "application/json", "X-Gatehouse": "1" };
  if (csrf) headers["X-CSRF-Token"] = csrf;
  // The page's language, for any email this call sends.
  if (document.documentElement.lang) headers["X-Gatehouse-Locale"] = document.documentElement.lang;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(basePath + path, {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    /* not JSON */
  }
  if (!res.ok) {
    const e = (data ?? {}) as ErrorBody;
    throw new ApiError(res.status, e.error ?? "server_error", e.login_url, e.error_description);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, csrf: string, body?: unknown) => request<T>("POST", path, csrf, body ?? {}),
  del: <T>(path: string, csrf: string, body?: unknown) => request<T>("DELETE", path, csrf, body),
  patch: <T>(path: string, csrf: string, body: unknown) => request<T>("PATCH", path, csrf, body),
  put: <T>(path: string, csrf: string, body: unknown) => request<T>("PUT", path, csrf, body),
  /** Unauthenticated endpoints (forgot, reset, verify). */
  public: <T>(path: string, body: unknown) => request<T>("POST", path, undefined, body),
};

export interface Provider {
  id: string;
  name: string;
  login_url?: string;
}
export interface Client {
  id: string;
  name: string;
  host?: string;
  kind: "config" | "cimd" | "dcr";
  first_party: boolean;
}
export interface Resource {
  url: string;
  name: string;
}
export interface User {
  id: string;
  email?: string;
  name?: string;
  picture?: string;
  upstream: string;
}
/** What a new password must meet (NIST SP 800-63B: length, and no common or breached ones). */
export interface PasswordPolicy {
  min_length: number;
  max_length: number;
  require_classes?: number;
  breach_check?: boolean;
}
export interface LocalOptions {
  enabled: boolean;
  /** The password form also signs in to a directory (LDAP), with a username. */
  directory?: boolean;
  signup: boolean;
  signup_domains?: string[];
  forgot: boolean;
  password_min_length: number;
  password_policy: PasswordPolicy;
  /** Sign-in with a code sent by email; magic_link: the email has a sign-in link too. */
  email_code?: boolean;
  magic_link?: boolean;
  /** Someone new can sign up with that code, without a password. */
  email_signup?: boolean;
}
export interface Org {
  id: string;
  slug: string;
  name: string;
}
/** A custom user attribute the user edits: on the account page with its value. */
export interface AttributeField {
  name: string;
  type: "string" | "bool" | "int" | "string_list";
  label: string;
  description?: string;
  /** Required at sign-up. */
  required?: boolean;
  max_length: number;
  max_items?: number;
  value?: AttributeValue;
}
export type AttributeValue = string | number | boolean | string[] | null;
export interface Interaction {
  stage: "login" | "consent" | "logout" | "mfa" | "device" | "organization";
  local?: LocalOptions;
  passkeys?: boolean;
  captcha?: CaptchaSettings;
  reauth?: boolean;
  methods?: string[];
  /** The user is signed in; the app asks for a stronger sign-in (a second step). */
  step_up?: boolean;
  theme: string;
  client?: Client;
  providers?: Provider[];
  user?: User;
  scopes?: string[];
  resource?: Resource;
  redirect_host?: string;
  loopback?: boolean;
  csrf?: string;
  /** The sign-up form's attributes. */
  signup_attributes?: AttributeField[];
  /** The organization picker's choices. */
  organizations?: Org[];
  /** The organization a sign-in is for, on the consent page. */
  organization?: Org;
}
export interface Session {
  id: string;
  current: boolean;
  upstream: string;
  created_at: number;
  last_seen_at: number;
  user_agent: string;
  ip: string;
}
export interface App {
  grant_id: string;
  client: Client;
  resource?: Resource;
  scopes: string[];
  created_at: number;
  last_used_at: number;
}
export interface Passkey {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number;
}
export interface Identity {
  id: string;
  upstream: string;
  provider: string;
  email?: string;
  created_at: number;
  last_login_at: number;
}
export interface Security {
  has_password: boolean;
  /** An emailed code signs the user in. */
  email_sign_in: boolean;
  totp: boolean;
  phone?: string;
  phone_verified: boolean;
  recovery_codes_left: number;
  passkeys: Passkey[];
  identities: Identity[];
  linkable: Provider[];
  recent_auth: boolean;
  reauth_url: string;
  amr: string[];
  features: { password: boolean; passkeys: boolean; link: boolean; delete: boolean; email: boolean; phone: boolean; sms: boolean };
  password_min_length: number;
  password_policy: PasswordPolicy;
}
export interface Account {
  profile: { name: string; email: string; email_verified: boolean; locale: string; locales: string[] };
  security: Security;
  user: User;
  roles: string[];
  sessions: Session[];
  apps: App[];
  csrf: string;
  theme: string;
  attributes: AttributeField[];
  /** The realm has organizations: the account page shows the organization panel. */
  organizations: boolean;
  /** Someone from the console is signed in as the user: security settings are hidden. */
  impersonation?: Impersonation;
}
export interface OrgMembership {
  organization: Org;
  role: string;
  roles: string[];
  /** The user is an owner or admin of it. */
  manage: boolean;
}
export interface OrgInvite {
  id: string;
  organization: Org;
  email: string;
  role: string;
  roles: string[];
  expires_at: number;
}
export interface AccountOrgs {
  memberships: OrgMembership[];
  invitations: OrgInvite[];
  custom_roles: string[];
}
export interface OrgMember {
  user: User;
  role: string;
  roles: string[];
}
export interface OrgPanel {
  organization: Org;
  members: OrgMember[];
  invitations: OrgInvite[];
}
/** A sign-in request (CIBA) waiting for the user, on the account page. */
export interface CIBARequest {
  id: string;
  client: Client;
  binding_message?: string;
  scopes: string[];
  resource?: Resource;
  created_at: number;
  expires_at: number;
  /** What approving needs that this sign-in lacks. */
  needs?: "reauth" | "mfa";
}
export interface CIBARequests {
  requests: CIBARequest[];
  reauth_url: string;
}
/** GET /api/v1/config: what pages outside an interaction need. */
export interface UIConfig {
  issuer: string;
  theme: string;
  account_url: string;
  captcha?: CaptchaSettings;
  /** The browser is in an impersonation: the UI shows a banner. */
  impersonation?: Impersonation;
}
/** A console user signed in as the user (impersonation), until expires_at. */
export interface Impersonation {
  admin: string;
  expires_at: number;
  csrf: string;
}
export interface Redirect {
  redirect: string;
}

/** Only follow redirects the server returned; it has already checked them. */
export function go(url: string) {
  window.location.assign(url);
}

/** The token from an email link: it travels in the URL fragment, never to the server's logs. */
export function linkToken(): string {
  const m = /(?:^|[#&])token=([^&]+)/.exec(window.location.hash);
  return m ? decodeURIComponent(m[1]) : "";
}

export interface TotpSetup {
  secret: string;
  uri: string;
}

export interface LoginStep {
  redirect?: string;
  stage?: "mfa" | "check_email" | "email_code" | "other_browser";
  methods?: string[];
  reason?: string;
  /** email_code: the email has a sign-in link too. */
  link?: boolean;
}
