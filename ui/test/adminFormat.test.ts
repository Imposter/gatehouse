import assert from "node:assert/strict";
import { test } from "node:test";
import en from "../locales/en.json" with { type: "json" };
import { authMethodLabel, clientTypeLabel, countText, grantTypeLabel, hostList, nameIdLabel, shortHash, sourceLabel, statusLabel, statusTone, when } from "../src/admin/format.ts";
import { lookup } from "../src/messages.ts";

const t = lookup("en", en as Record<string, string>);
const at = (y: number, mo: number, d: number, h = 21, mi = 51) => new Date(y, mo - 1, d, h, mi).getTime() / 1000;

test("when: one compact line, the full date in full", () => {
  const now = at(2026, 12, 18, 23, 0);
  assert.equal(when(at(2026, 12, 18), "en-GB", now).short, "21:51");
  assert.equal(when(at(2026, 12, 18), "en-US", now).short, "9:51 PM");
  assert.equal(when(at(2026, 12, 17), "en-US", now).short, "Dec 17, 9:51 PM");
  assert.equal(when(at(2025, 12, 17), "en-US", now).short, "Dec 17, 2025");
  assert.match(when(at(2025, 12, 17), "en-US", now).full, /Wednesday, December 17, 2025/);
  assert.deepEqual(when(undefined, "en", now), { short: "—", full: "—" });
});

test("counts are pluralized and formatted", () => {
  assert.equal(countText(t, 1, "clients", "en"), "1 client");
  assert.equal(countText(t, 6, "clients", "en"), "6 clients");
  assert.equal(countText(t, 1284, "users", "en"), "1,284 users");
  assert.equal(countText(t, 2, "secrets_redacted", "en"), "2 secrets redacted");
});

test("labels, falling back to the raw value", () => {
  assert.equal(authMethodLabel(t, "client_secret_basic"), "Secret (basic)");
  assert.equal(authMethodLabel(t, "something_new"), "something_new");
  assert.equal(grantTypeLabel(t, "client_credentials"), "Client credentials");
  assert.equal(grantTypeLabel(t, "urn:ietf:params:oauth:grant-type:device_code"), "Device code");
  assert.equal(grantTypeLabel(t, "urn:example:custom"), "urn:example:custom");
  assert.equal(clientTypeLabel(t, "public"), "Public app");
  assert.equal(clientTypeLabel(t, "public", "long"), "Public app (native or browser)");
  assert.equal(sourceLabel(t, "config"), "Configuration file");
  assert.equal(statusLabel(t, "locked"), "Locked");
  assert.equal(statusTone("locked"), "warning");
  assert.equal(statusTone("whatever"), "neutral");
  assert.equal(nameIdLabel(t, "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"), "Email");
  assert.equal(nameIdLabel(t, "persistent"), "Persistent (per service provider)");
});

test("instances: a short config hash, and host names as a list in the language", () => {
  assert.equal(shortHash("3f2a9c1be04d7e8a5b6c"), "3f2a9c1be04d");
  assert.equal(hostList(["web-1", "web-2", "web-3"], "en"), "web-1, web-2, and web-3");
  assert.equal(hostList(["web-1"], "de"), "web-1");
  assert.equal(hostList(["", ""], "en"), "?");
});
