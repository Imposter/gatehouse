import assert from "node:assert/strict";
import { test } from "node:test";
import { fold, moveActive, rank, score, type SearchItem } from "../src/admin/searchRank.ts";
import { typedMatches } from "../src/admin/typed.ts";

const items: SearchItem[] = [
  { kind: "user", id: "u1", label: "Dana Ortiz", detail: "dana@acme.com", href: "#/users/u1" },
  { kind: "user", id: "u2", label: "José Dánez", detail: "jose@acme.com", href: "#/users/u2" },
  { kind: "client", id: "acme-web", label: "Acme Web", detail: "acme-web", href: "#/clients/acme-web" },
  { kind: "client", id: "billing-portal", label: "Billing portal", detail: "billing-portal", href: "#/clients/billing-portal" },
  { kind: "group", id: "eng", label: "eng", href: "#/groups/eng" },
  { kind: "group", id: "eng-platform", label: "eng/platform", detail: "Platform team", href: "#/groups/eng-platform" },
];

test("folding", () => {
  assert.equal(fold("José DÁNEZ"), "jose danez");
});

test("scores: exact, prefix, word, substring, none", () => {
  assert.equal(score("eng", items[4]), 100);
  assert.equal(score("Dana", items[0]), 80);
  assert.equal(score("ortiz", items[0]), 60);
  assert.equal(score("rti", items[0]), 40);
  assert.equal(score("acme.com", items[0]), 30);
  assert.equal(score("zzz", items[0]), 0);
  assert.equal(score("   ", items[0]), 0);
  assert.equal(score("jose", items[1]), 80);
});

test("ranking", () => {
  assert.deepEqual(
    rank("eng", items).map((i) => i.id),
    ["eng", "eng-platform"],
  );
  // "dan" matches Dana by prefix and José Dánez by word: Dana first.
  assert.deepEqual(
    rank("dan", items).map((i) => i.id),
    ["u1", "u2"],
  );
  assert.deepEqual(rank("acme", items, 1).map((i) => i.id), ["acme-web"]);
  assert.deepEqual(rank("", items), []);
});

test("arrow keys wrap", () => {
  assert.equal(moveActive(-1, 3, "ArrowDown"), 0);
  assert.equal(moveActive(2, 3, "ArrowDown"), 0);
  assert.equal(moveActive(0, 3, "ArrowUp"), 2);
  assert.equal(moveActive(-1, 3, "ArrowUp"), 2);
  assert.equal(moveActive(1, 3, "Home"), 0);
  assert.equal(moveActive(1, 3, "End"), 2);
  assert.equal(moveActive(0, 0, "ArrowDown"), -1);
});

test("typed confirmation", () => {
  assert.ok(typedMatches("billing-portal", "billing-portal"));
  assert.ok(typedMatches("  billing-portal ", "billing-portal"));
  assert.ok(!typedMatches("billing-por", "billing-portal"));
  assert.ok(!typedMatches("Billing-Portal", "billing-portal"));
  assert.ok(!typedMatches("", ""));
  assert.ok(!typedMatches("  ", " "));
  // Composed and decomposed accents are the same text.
  assert.ok(typedMatches("Jose\u0301", "Jos\u00e9"));
});
