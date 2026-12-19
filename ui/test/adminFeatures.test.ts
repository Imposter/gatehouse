import assert from "node:assert/strict";
import { test } from "node:test";
import { featureChange, featureTarget, parseFlow, setYamlPath, writeFlow } from "../src/admin/featureYaml.ts";

test("a field set in an empty setting", () => {
  assert.equal(setYamlPath("", ["enabled"], "false"), "enabled: false\n");
  assert.equal(setYamlPath("{}\n", ["email_code", "enabled"], "true"), "email_code:\n  enabled: true\n");
  assert.equal(setYamlPath("null\n", ["enabled"], "true"), "enabled: true\n");
});

test("a field changed in a block mapping, the rest kept", () => {
  const doc = "# passkeys\nenabled: true # on\nrp_name: Example\n";
  assert.equal(setYamlPath(doc, ["enabled"], "false"), "# passkeys\nenabled: false # on\nrp_name: Example\n");
  assert.equal(setYamlPath("rp_name: Example\n", ["enabled"], "false"), "rp_name: Example\nenabled: false\n");
});

test("a nested field, in blocks", () => {
  const doc = "enabled: true\nemail_code:\n  ttl: 5m\n  # the code\n  length: 8\nsignup: open\n";
  assert.equal(setYamlPath(doc, ["email_code", "enabled"], "true"), "enabled: true\nemail_code:\n  ttl: 5m\n  # the code\n  length: 8\n  enabled: true\nsignup: open\n");
  assert.equal(setYamlPath(doc, ["magic_link", "enabled"], "true"), doc + "magic_link:\n  enabled: true\n");
  assert.equal(setYamlPath("email_code:\nsignup: open\n", ["email_code", "enabled"], "true"), "email_code:\n  enabled: true\nsignup: open\n");
  // Lists of lists elsewhere are left alone.
  const withList = "signup_domains:\n  - example.com\n  - example.org\nsignup: domains\n";
  assert.equal(setYamlPath(withList, ["signup"], "invite"), "signup_domains:\n  - example.com\n  - example.org\nsignup: invite\n");
});

test("a nested field, in flow mappings", () => {
  assert.equal(setYamlPath("{enabled: true}\n", ["enabled"], "false"), "{enabled: false}\n");
  assert.equal(setYamlPath("{enabled: true}\n", ["signup"], "open"), "{enabled: true, signup: open}\n");
  assert.equal(setYamlPath("idp: {enabled: false, key_type: rsa}\n", ["idp", "enabled"], "true"), "idp: {enabled: true, key_type: rsa}\n");
  assert.equal(setYamlPath("{a: {b: 1}, c: [x, y]}", ["a", "d"], "2"), "{a: {b: 1, d: 2}, c: [x, y]}\n");
  assert.equal(setYamlPath("console: {access: {emails: [a@example.com]}}\nruntime_config: true\n", ["runtime_config"], "false"), "console: {access: {emails: [a@example.com]}}\nruntime_config: false\n");
});

test("a block a level down, the key with a comment", () => {
  const doc = "metrics:\n  enabled: false # off for now\ntraces:\n  enabled: true\n";
  assert.equal(setYamlPath(doc, ["metrics", "enabled"], "true"), "metrics:\n  enabled: true # off for now\ntraces:\n  enabled: true\n");
});

test("flow mappings read and written", () => {
  const e = parseFlow('{a: "x, y", b: {c: [1, 2]}, d: \'it\'\'s\'}');
  assert.deepEqual(e, [
    { key: "a", value: '"x, y"' },
    { key: "b", value: [{ key: "c", value: "[1, 2]" }] },
    { key: "d", value: "'it''s'" },
  ]);
  assert.equal(writeFlow(e), '{a: "x, y", b: {c: [1, 2]}, d: \'it\'\'s\'}');
  assert.throws(() => parseFlow("{a: 1"));
});

test("a list where a mapping goes is refused", () => {
  assert.throws(() => setYamlPath("- a\n- b\n", ["enabled"], "true"));
});

test("where a feature's change goes", () => {
  assert.equal(featureTarget({ source: "default", scope: "shared" }, false), "top");
  assert.equal(featureTarget({ source: "realm", scope: "shared" }, true), "realm");
  assert.equal(featureTarget({ source: "top", scope: "shared" }, true), "top");
  assert.equal(featureTarget({ source: "default", scope: "shared" }, true), "realm");
  assert.equal(featureTarget({ source: "default", scope: "realm" }, true), "realm");
  assert.equal(featureTarget({ source: "top", scope: "server" }, true), "top");
  const local = { key: "local", source: "realm", scope: "shared", realm_yaml: "signup: open\n", top_yaml: "enabled: true\n" };
  assert.deepEqual(featureChange(local, true, "local.email_code.enabled", "true"), { key: "local", at: "realm", yaml: "signup: open\nemail_code:\n  enabled: true\n" });
  assert.deepEqual(featureChange({ ...local, source: "top" }, false, "local.signup", "invite"), { key: "local", at: "top", yaml: "enabled: true\nsignup: invite\n" });
  assert.throws(() => featureChange(local, false, "passkeys.enabled", "true"));
});
