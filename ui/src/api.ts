// The JSON API Gatehouse serves for its UI. Every request is same-origin; state-changing
// ones carry the CSRF token from the matching GET in the X-CSRF-Token header.

/** The issuer's base path: everything before /ui/ in this page's path. */
export const basePath = (() => {
  const p = window.location.pathname;
  const i = p.lastIndexOf("/ui/");
  return i >= 0 ? p.slice(0, i) : "";
})();

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public loginUrl?: string,
  ) {
    super(code);
  }
}

async function request<T>(method: string, path: string, csrf?: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (csrf) headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(basePath + path, {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    /* not JSON */
  }
  if (!res.ok) throw new ApiError(res.status, data?.error ?? "server_error", data?.login_url);
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, csrf: string, body?: unknown) => request<T>("POST", path, csrf, body ?? {}),
  del: <T>(path: string, csrf: string) => request<T>("DELETE", path, csrf),
};

export interface Provider {
  id: string;
  name: string;
  login_url: string;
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
export interface Interaction {
  stage: "login" | "consent" | "logout";
  theme: string;
  client?: Client;
  providers?: Provider[];
  user?: User;
  scopes?: string[];
  resource?: Resource;
  redirect_host?: string;
  loopback?: boolean;
  csrf?: string;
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
export interface Account {
  user: User;
  roles: string[];
  sessions: Session[];
  apps: App[];
  csrf: string;
  theme: string;
}
export interface Redirect {
  redirect: string;
}

/** Only follow redirects the server returned; it has already checked them. */
export function go(url: string) {
  window.location.assign(url);
}
