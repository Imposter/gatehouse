// The admin API's paths, and the console's levels: no imports, so the tests run them
// as they are.

export type Level = "viewer" | "operator" | "admin";

const rank: Record<Level, number> = { viewer: 1, operator: 2, admin: 3 };

/** Whether a console level covers another. */
export const covers = (have: Level, need: Level) => rank[have] >= rank[need];

export type EntityKind = "client" | "resource" | "role";

export const base = "/admin/api/v1";

/** A query string of the parameters that have values ("" without any). */
export function query(params: Record<string, string | number | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

/** The path of an entity's endpoints. Resources are named by URL, so theirs is a query. */
export function entityPath(kind: EntityKind, name?: string, suffix = ""): string {
  const e = encodeURIComponent;
  switch (kind) {
    case "client":
      return name === undefined ? `${base}/clients` : `${base}/clients/${e(name)}${suffix}`;
    case "role":
      return name === undefined ? `${base}/roles` : `${base}/roles/${e(name)}${suffix}`;
    case "resource":
      return name === undefined ? `${base}/resources` : `${base}/resource${suffix}${query({ url: name })}`;
  }
}
