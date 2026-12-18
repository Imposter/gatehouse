// Ranking for the top bar's search over users, clients and groups. No imports, so the tests
// run this as it is.

export type SearchKind = "user" | "client" | "group";

export interface SearchItem {
  kind: SearchKind;
  /** The ID (user ID, client ID, group name). */
  id: string;
  /** What the result shows first (a name, else the ID). */
  label: string;
  /** A second line: an email, a client ID, a group path. */
  detail?: string;
  /** Where choosing it goes (a "#/..." link). */
  href: string;
}

/** Lower case, without accents, so "José" matches "jose". */
export function fold(s: string): string {
  return s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

/** How well an item matches the query: 0 for not at all, higher for better. */
export function score(query: string, item: SearchItem): number {
  const q = fold(query.trim());
  if (!q) return 0;
  const label = fold(item.label);
  const id = fold(item.id);
  const detail = fold(item.detail ?? "");
  if (label === q || id === q || detail === q) return 100;
  if (label.startsWith(q)) return 80;
  if (id.startsWith(q) || detail.startsWith(q)) return 70;
  if (label.split(/[\s@._/-]+/).some((w) => w.startsWith(q))) return 60;
  if (label.includes(q)) return 40;
  if (id.includes(q) || detail.includes(q)) return 30;
  return 0;
}

const kindOrder: Record<SearchKind, number> = { user: 0, client: 1, group: 2 };

/** The items that match, best first (then shorter labels, then by kind and label), at most `limit`. */
export function rank(query: string, items: SearchItem[], limit = 8): SearchItem[] {
  return items
    .map((item) => ({ item, s: score(query, item) }))
    .filter((x) => x.s > 0)
    .sort(
      (a, b) =>
        b.s - a.s ||
        a.item.label.length - b.item.label.length ||
        kindOrder[a.item.kind] - kindOrder[b.item.kind] ||
        a.item.label.localeCompare(b.item.label),
    )
    .slice(0, limit)
    .map((x) => x.item);
}

/** The next highlighted result for an arrow key: wraps around; -1 is "none". */
export function moveActive(active: number, count: number, key: "ArrowDown" | "ArrowUp" | "Home" | "End"): number {
  if (count === 0) return -1;
  switch (key) {
    case "ArrowDown":
      return active < 0 ? 0 : (active + 1) % count;
    case "ArrowUp":
      return active <= 0 ? count - 1 : active - 1;
    case "Home":
      return 0;
    case "End":
      return count - 1;
  }
}
