import assert from "node:assert/strict";
import { test } from "node:test";
import { currentCursor, firstPage, localPage, newer, older, pageIndex, pageRange } from "../src/admin/listMath.ts";

test("page ranges", () => {
  assert.deepEqual(pageRange(0, 50, 50, 1284), { from: 1, to: 50, total: 1284 });
  assert.deepEqual(pageRange(1, 50, 50, 1284), { from: 51, to: 100, total: 1284 });
  // The last, short page.
  assert.deepEqual(pageRange(25, 50, 34, 1284), { from: 1251, to: 1284, total: 1284 });
  // Without a total, and empty.
  assert.deepEqual(pageRange(2, 25, 10), { from: 51, to: 60, total: undefined });
  assert.deepEqual(pageRange(0, 50, 0, 0), { from: 0, to: 0, total: 0 });
  // Nonsense in, sense out.
  assert.deepEqual(pageRange(-1, 0, 3), { from: 1, to: 3, total: undefined });
});

test("cursor stack", () => {
  let s = firstPage();
  assert.equal(pageIndex(s), 0);
  assert.equal(currentCursor(s), undefined);
  s = older(s, "c1");
  s = older(s, "c2");
  assert.equal(pageIndex(s), 2);
  assert.equal(currentCursor(s), "c2");
  s = newer(s);
  assert.equal(currentCursor(s), "c1");
  s = newer(newer(s));
  assert.equal(pageIndex(s), 0);
  assert.equal(currentCursor(s), undefined);
});

test("local pages", () => {
  const all = Array.from({ length: 7 }, (_, i) => i);
  assert.deepEqual(localPage(all, undefined, 3), { items: [0, 1, 2], next: "3", total: 7 });
  assert.deepEqual(localPage(all, "6", 3), { items: [6], next: undefined, total: 7 });
  assert.deepEqual(localPage(all, "junk", 3).items, [0, 1, 2]);
  assert.deepEqual(localPage([], undefined, 3), { items: [], next: undefined, total: 0 });
});
