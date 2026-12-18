// The console's routes: the URL hash, "#/<section>/<id>/<tab>?<query>". No imports, so the
// tests run this as it is.

/** Where the hash points. */
export interface Route {
  /** The view: "users", "clients", ... ("dashboard" when the hash is empty). */
  section: string;
  /** The item in that view ("#/users/<id>"), if any. */
  id?: string;
  /** The item's tab ("#/users/<id>/security"); a view's default tab has no segment. */
  tab?: string;
  /** Segments after the tab, for views that nest deeper. */
  rest: string[];
  /** Parameters after "?" (filters a list keeps in the URL). */
  query: Record<string, string>;
}

const decode = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s; // a malformed escape: the segment as written
  }
};

/** Parses a hash ("#/users/u1/security?x=1", "#/", ""). */
export function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const q = raw.indexOf("?");
  const path = q >= 0 ? raw.slice(0, q) : raw;
  const query: Record<string, string> = {};
  if (q >= 0) new URLSearchParams(raw.slice(q + 1)).forEach((v, k) => (query[k] = v));
  const [section = "dashboard", id, tab, ...rest] = path.split("/").filter(Boolean).map(decode);
  return { section, id, tab, rest, query };
}

/** The hash of a route from its parts: link("users", id, "security") is "#/users/<id>/security". */
export function link(...parts: (string | undefined)[]): string {
  return "#/" + parts.filter((p): p is string => p !== undefined && p !== "").map(encodeURIComponent).join("/");
}

/** link() with a query: the parameters that have values, in order. */
export function linkWith(query: Record<string, string | undefined>, ...parts: (string | undefined)[]): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== "") u.set(k, v);
  const s = u.toString();
  return link(...parts) + (s ? `?${s}` : "");
}
