// Run with: npm test (node --test; Node strips the TypeScript types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { link, linkWith, parseRoute } from "../src/admin/route.ts";

test("an empty hash is the dashboard", () => {
  for (const h of ["", "#", "#/"]) assert.deepEqual(parseRoute(h), { section: "dashboard", id: undefined, tab: undefined, rest: [], query: {} });
});

test("section, item and tab", () => {
  assert.deepEqual(parseRoute("#/users"), { section: "users", id: undefined, tab: undefined, rest: [], query: {} });
  const r = parseRoute("#/users/u_8f2/security");
  assert.equal(r.section, "users");
  assert.equal(r.id, "u_8f2");
  assert.equal(r.tab, "security");
  assert.deepEqual(parseRoute("#/webhooks/siem/deliveries/42").rest, ["42"]);
  // Trailing and doubled slashes don't make empty segments.
  assert.equal(parseRoute("#/users//u1/").id, "u1");
});

test("ids are decoded, and links encode them", () => {
  const url = "https://api.example.com/v1?x=1";
  const h = link("resources", url, "access");
  assert.equal(h, "#/resources/https%3A%2F%2Fapi.example.com%2Fv1%3Fx%3D1/access");
  const r = parseRoute(h);
  assert.equal(r.id, url);
  assert.equal(r.tab, "access");
  // A malformed escape is kept as written rather than throwing.
  assert.equal(parseRoute("#/users/%E0%A4%A").id, "%E0%A4%A");
  // link leaves out missing parts, so the default tab has no segment.
  assert.equal(link("users", "u1", undefined), "#/users/u1");
  assert.equal(link("users", "u1", ""), "#/users/u1");
});

test("queries", () => {
  const r = parseRoute("#/users?status=disabled&q=dana%20o");
  assert.equal(r.section, "users");
  assert.deepEqual(r.query, { status: "disabled", q: "dana o" });
  assert.equal(linkWith({ status: "locked", q: "", x: undefined }, "users"), "#/users?status=locked");
  assert.equal(linkWith({}, "users", "u1"), "#/users/u1");
});
