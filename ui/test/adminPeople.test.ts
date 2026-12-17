// Run with: npm test (node --test; Node strips the TypeScript types).
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  attrInput,
  attrValue,
  dayDiff,
  deviceOf,
  grantFiltersFrom,
  grantFiltersQuery,
  grantMatches,
  mfaKind,
  roleTarget,
  sameInput,
  slugify,
  userFiltersFrom,
  userFiltersQuery,
  userState,
  whenOf,
} from "../src/admin/pages/peopleLogic.ts";
import { linkWith, parseRoute } from "../src/admin/route.ts";

test("user filters round-trip through the hash", () => {
  const f = { q: "dana", status: "locked" as const, upstream: "google" };
  const hash = linkWith(userFiltersQuery(f), "users");
  assert.equal(hash, "#/users?q=dana&status=locked&upstream=google");
  assert.deepEqual(userFiltersFrom(parseRoute(hash).query), f);
  // Empty filters leave no query; unknown statuses are dropped.
  assert.equal(linkWith(userFiltersQuery({ q: " ", status: "", upstream: "" }), "users"), "#/users");
  assert.deepEqual(userFiltersFrom({ status: "sleeping" }), { q: "", status: "", upstream: "" });
});

test("grant filters round-trip through the hash", () => {
  const f = { q: "", client: "acme-web", user: "u1", revoked: true };
  const hash = linkWith(grantFiltersQuery(f), "grants");
  assert.equal(hash, "#/grants?client=acme-web&user=u1&revoked=1");
  assert.deepEqual(grantFiltersFrom(parseRoute(hash).query), f);
  assert.equal(grantFiltersFrom({ revoked: "yes" }).revoked, false);
});

test("a grant search matches the user and the client, ignoring case", () => {
  const g = { user_id: "u_8f2", user_email: "dana@acme.com", user_name: "Dana Ortiz", client_id: "acme-web", client_name: "Acme Web" };
  for (const q of ["", "DANA", "ortiz", "acme.com", "u_8f", "acme-web", "web"]) assert.ok(grantMatches(g, q), q);
  assert.ok(!grantMatches(g, "lee"));
  assert.ok(!grantMatches({ user_id: "u2", client_id: "c" }, "x"));
});

test("a user's state: disabled, then locked, then unverified", () => {
  const now = 1_000_000;
  const base = { disabled: false, email: "a@b.c", email_verified: true, locked_until: 0 };
  assert.equal(userState(base, now), "active");
  assert.equal(userState({ ...base, email_verified: false }, now), "unverified");
  assert.equal(userState({ ...base, email_verified: false, locked_until: now + 60 }, now), "locked");
  assert.equal(userState({ ...base, locked_until: now - 1 }, now), "active"); // the lockout ended
  assert.equal(userState({ ...base, disabled: true, locked_until: now + 60 }, now), "disabled");
  assert.equal(userState({ ...base, email: undefined, email_verified: false }, now), "active"); // no address to confirm
});

test("the strongest second factor", () => {
  assert.equal(mfaKind(undefined), "none");
  assert.equal(mfaKind({ totp: false, passkeys: 0, phone: false }), "none");
  assert.equal(mfaKind({ totp: true, passkeys: 0, phone: true }), "totp");
  assert.equal(mfaKind({ totp: true, passkeys: 2, phone: false }), "passkey");
  assert.equal(mfaKind({ totp: false, passkeys: 0, phone: true }), "phone");
});

test("when something happened, in calendar days", () => {
  const at = (y: number, m: number, d: number, h = 12) => Math.floor(new Date(y, m - 1, d, h).getTime() / 1000);
  const now = at(2026, 12, 17, 10);
  assert.deepEqual(whenOf(0, now), { kind: "never" });
  assert.deepEqual(whenOf(at(2026, 12, 17, 1), now), { kind: "today" });
  assert.deepEqual(whenOf(at(2026, 12, 16, 23), now), { kind: "yesterday" });
  assert.deepEqual(whenOf(at(2026, 12, 14), now), { kind: "days_ago", days: 3 });
  assert.deepEqual(whenOf(at(2026, 12, 10), now), { kind: "date" });
  assert.deepEqual(whenOf(at(2026, 12, 18), now), { kind: "tomorrow" });
  assert.deepEqual(whenOf(at(2026, 12, 22), now), { kind: "in_days", days: 5 });
  assert.deepEqual(whenOf(at(2027, 1, 30), now), { kind: "date" });
  // Across a month and a year.
  assert.equal(dayDiff(at(2026, 12, 31), at(2027, 1, 1)), 1);
});

test("attribute values: form text in, API values out", () => {
  assert.equal(attrInput("string", "x"), "x");
  assert.equal(attrInput("string", undefined), "");
  assert.equal(attrInput("int", 42), "42");
  assert.equal(attrInput("bool", true), true);
  assert.deepEqual(attrInput("string_list", ["a", 1, "b"]), ["a", "b"]);
  assert.equal(attrValue("string", "  hi "), "hi");
  assert.equal(attrValue("string", "  "), null);
  assert.equal(attrValue("int", "-7"), -7);
  assert.equal(attrValue("int", ""), null);
  assert.equal(attrValue("int", "1.5"), "invalid");
  assert.equal(attrValue("int", "99999999999999999999"), "invalid");
  assert.equal(attrValue("bool", false), null);
  assert.equal(attrValue("bool", true), true);
  assert.equal(attrValue("string_list", []), null);
  assert.deepEqual(attrValue("string_list", ["a"]), ["a"]);
  assert.ok(sameInput(["a", "b"], ["a", "b"]));
  assert.ok(!sameInput(["a"], ["a", "b"]));
  assert.ok(!sameInput("", []));
  assert.ok(sameInput(true, true));
});

test("slugs, role targets and devices", () => {
  assert.equal(slugify("Acme Corp."), "acme-corp");
  assert.equal(slugify("  Café Zürich  "), "cafe-zurich");
  assert.deepEqual(roleTarget("client:acme-web"), { client_id: "acme-web", resource: "" });
  assert.deepEqual(roleTarget("resource:https://api.example.com"), { client_id: "", resource: "https://api.example.com" });
  assert.deepEqual(roleTarget(undefined), { client_id: "", resource: "" });
  assert.equal(deviceOf("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"), "Safari · macOS");
  assert.equal(deviceOf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 Edg/120.0"), "Edge · Windows");
  assert.equal(deviceOf("curl/8.4.0"), "curl/8.4.0");
  assert.equal(deviceOf(""), "");
});
