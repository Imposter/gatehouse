// Paging arithmetic for the console's lists (Pager, useList). No imports, so the tests run
// this as it is.

/** The rows a page shows, counted from 1: "from–to of total". from is 0 for an empty page. */
export interface PageRange {
  from: number;
  to: number;
  /** All the rows, when the API says how many. */
  total?: number;
}

/** The range of page `index` (from 0) of `size` rows, which holds `count` rows. */
export function pageRange(index: number, size: number, count: number, total?: number): PageRange {
  const start = Math.max(0, index) * Math.max(1, size);
  if (count <= 0) return { from: 0, to: 0, total };
  return { from: start + 1, to: start + count, total };
}

/**
 * Cursor paging. stack[i] is the cursor page i was loaded with (page 0 has none); moving
 * Older pushes the page's next cursor, Newer pops one.
 */
export type CursorStack = (string | undefined)[];

export const firstPage = (): CursorStack => [undefined];
export const pageIndex = (s: CursorStack) => Math.max(0, s.length - 1);
export const currentCursor = (s: CursorStack) => s[s.length - 1];
export const older = (s: CursorStack, next: string): CursorStack => [...s, next];
export const newer = (s: CursorStack): CursorStack => (s.length > 1 ? s.slice(0, -1) : s);

/** One page of a list the API returns whole: the cursor is the offset, as text. */
export function localPage<T>(all: T[], cursor: string | undefined, size: number): { items: T[]; next?: string; total: number } {
  const at = Math.max(0, Number.parseInt(cursor ?? "0", 10) || 0);
  const items = all.slice(at, at + size);
  const end = at + items.length;
  return { items, next: end < all.length ? String(end) : undefined, total: all.length };
}
