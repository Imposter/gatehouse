import assert from "node:assert/strict";
import { test } from "node:test";
import {
  catalogKey,
  controlOf,
  isUnset,
  problemKey,
  shortDuration,
  fits,
  formFirst,
  getAt,
  isDuration,
  keysOf,
  parseYamlTree,
  plainSafe,
  scalarFor,
  setAt,
  startValue,
  textOf,
  textsOf,
  summarize,
  validValue,
  writeYamlTree,
  YamlFormError,
  type SchemaField,
} from "../src/admin/settingsForm.ts";

const roundTrip = (s: string) => writeYamlTree(parseYamlTree(s));

test("parseYamlTree reads the YAML the server writes", () => {
  const doc = `# who may sign in
signup: open   # anyone
signup_domains:
  - example.com
  - "example.org"
lockout: 15m
link_ttl: '24h'
email_code:
  enabled: true
  ttl: 10m
password_min_length: 12
`;
  const n = parseYamlTree(doc);
  assert.deepEqual(keysOf(n), ["signup", "signup_domains", "lockout", "link_ttl", "email_code", "password_min_length"]);
  assert.equal(textOf(getAt(n, ["signup"])), "open");
  assert.deepEqual(textsOf(getAt(n, ["signup_domains"])), ["example.com", "example.org"]);
  assert.equal(textOf(getAt(n, ["link_ttl"])), "24h");
  assert.equal(textOf(getAt(n, ["email_code", "ttl"])), "10m");
  // Written back: block style, the values as they were written, no comments.
  assert.equal(
    writeYamlTree(n),
    `signup: open
signup_domains:
  - example.com
  - "example.org"
lockout: 15m
link_ttl: '24h'
email_code:
  enabled: true
  ttl: 10m
password_min_length: 12
`,
  );
});

test("parseYamlTree reads flow collections, lists of mappings and block text", () => {
  const n = parseYamlTree(`console:
    access: {emails: [admin@example.com, "b@example.com"], any_user: false}
    empty: []
    none: {}
upstreams:
  - id: google
    scopes: [openid, email]
  - id: corp
    name: 'Corp''s IdP'
note: |
  line one

  line three
`);
  assert.deepEqual(textsOf(getAt(n, ["console", "access", "emails"])), ["admin@example.com", "b@example.com"]);
  assert.equal(textOf(getAt(n, ["console", "access", "any_user"])), "false");
  assert.deepEqual(getAt(n, ["console", "empty"]), { t: "list", items: [] });
  assert.deepEqual(getAt(n, ["console", "none"]), { t: "map", entries: [] });
  assert.equal(textOf(getAt(n, ["upstreams", 1, "name"])), "Corp's IdP");
  assert.deepEqual(textsOf(getAt(n, ["upstreams", 0, "scopes"])), ["openid", "email"]);
  assert.equal(textOf(getAt(n, ["note"])), "line one\n\nline three\n");
  // Read again from what it writes, the same tree.
  assert.deepEqual(parseYamlTree(writeYamlTree(n)), n);
});

test("parseYamlTree reads a value or a list on its own, and nothing as null", () => {
  assert.deepEqual(parseYamlTree('":8080"\n'), { t: "scalar", raw: '":8080"' });
  assert.equal(textOf(parseYamlTree('":8080"\n')), ":8080");
  assert.deepEqual(textsOf(parseYamlTree("- 10.0.0.0/8\n- 192.168.0.0/16\n")), ["10.0.0.0/8", "192.168.0.0/16"]);
  assert.deepEqual(parseYamlTree(""), { t: "scalar", raw: "" });
  assert.deepEqual(parseYamlTree("# nothing\n"), { t: "scalar", raw: "" });
  assert.equal(textOf(getAt(parseYamlTree("url: https://x.example.com:8443/a#b\n"), ["url"])), "https://x.example.com:8443/a#b");
  assert.equal(roundTrip("enabled:\n"), "enabled:\n");
  assert.equal(roundTrip("{}\n"), "");
  assert.equal(roundTrip("[]\n"), "[]\n");
});

test("parseYamlTree refuses what the form can't read", () => {
  for (const doc of [
    "a: &x 1\nb: *x\n",
    "a: !!str 1\n",
    "a: >\n  folded\n",
    "a: one\n  two\n",
    'a: "one\n  two"\n',
    "a: [one,\n  two]\n",
    "a: 1\na: 2\n",
    "<<: {a: 1}\n",
    "a:\n  b: 1\n c: 2\n",
  ]) {
    assert.throws(() => parseYamlTree(doc), YamlFormError, doc);
  }
});

test("setAt changes one value, keeps the order, adds new keys last and removes", () => {
  const n = parseYamlTree("signup: invite\nlockout: 15m\nemail_code:\n  enabled: true\n");
  const a = setAt(n, ["signup"], scalarFor("string", "open"));
  assert.equal(writeYamlTree(a), "signup: open\nlockout: 15m\nemail_code:\n  enabled: true\n");
  const b = setAt(a, ["email_code", "ttl"], scalarFor("duration", "5m"));
  assert.equal(writeYamlTree(b), "signup: open\nlockout: 15m\nemail_code:\n  enabled: true\n  ttl: 5m\n");
  const c = setAt(b, ["lockout"], undefined);
  assert.equal(writeYamlTree(c), "signup: open\nemail_code:\n  enabled: true\n  ttl: 5m\n");
  // On a null (a setting not in the file), a mapping is made.
  assert.equal(writeYamlTree(setAt(parseYamlTree(""), ["magic_link", "enabled"], scalarFor("bool", "true"))), "magic_link:\n  enabled: true\n");
  // Every field removed: nothing, which removes the setting.
  assert.equal(writeYamlTree(setAt(parseYamlTree("signup: open\n"), ["signup"], undefined)), "");
  assert.equal(writeYamlTree(setAt(n, [], undefined)), "");
  // The tree it was given is unchanged.
  assert.equal(writeYamlTree(n), "signup: invite\nlockout: 15m\nemail_code:\n  enabled: true\n");
  // A list's item.
  const l = setAt(parseYamlTree("- a\n- b\n"), [1], undefined);
  assert.deepEqual(textsOf(l), ["a"]);
});

test("scalarFor writes text plain only when it reads back as the same text", () => {
  assert.deepEqual(scalarFor("string", "open"), { t: "scalar", raw: "open" });
  assert.deepEqual(scalarFor("string", "true"), { t: "scalar", raw: '"true"' });
  assert.deepEqual(scalarFor("string", "8080"), { t: "scalar", raw: '"8080"' });
  assert.deepEqual(scalarFor("string", ":8080"), { t: "scalar", raw: '":8080"' });
  assert.deepEqual(scalarFor("string", "a: b"), { t: "scalar", raw: '"a: b"' });
  assert.deepEqual(scalarFor("string", ""), { t: "scalar", raw: '""' });
  assert.deepEqual(scalarFor("string", "${SMTP_HOST}"), { t: "scalar", raw: "${SMTP_HOST}" });
  assert.deepEqual(scalarFor("int", "12"), { t: "scalar", raw: "12" });
  assert.deepEqual(scalarFor("int", ""), { t: "scalar", raw: "" });
  assert.deepEqual(scalarFor("float", "0.5"), { t: "scalar", raw: "0.5" });
  assert.deepEqual(scalarFor("bool", "false"), { t: "scalar", raw: "false" });
  for (const s of ["https://id.example.com", "ES256", "a-b", "/var/lib/gatehouse", "10m", "x y"]) assert.ok(plainSafe(s), s);
  for (const s of ["", " x", "-1", "null", "~", "yes", "#x", "[a]", "{a}", "*a", "&a", "!a", "x #y", "a:", "1e3", "0x1f", "line\nline"]) assert.ok(!plainSafe(s), s);
  // What it writes, read back, is the text.
  for (const s of ["true", "a: b", "x #y", 'say "hi"', "it's", "multi\nline", "  pad"]) {
    assert.equal(textOf(getAt(parseYamlTree(writeYamlTree(setAt(parseYamlTree(""), ["k"], scalarFor("string", s)))), ["k"])), s, s);
  }
});

const local: SchemaField = {
  name: "local",
  kind: "object",
  fields: [
    { name: "enabled", kind: "bool" },
    { name: "signup", kind: "string", enum: ["invite", "domains", "open"] },
    { name: "signup_domains", kind: "list", item: { kind: "string" } },
    { name: "lockout", kind: "duration" },
    { name: "email_code", kind: "object", fields: [{ name: "enabled", kind: "bool" }] },
  ],
};

test("controlOf, hasForm and formFirst from the schema", () => {
  assert.equal(controlOf({ kind: "duration" }), "scalar");
  assert.equal(controlOf({ kind: "list", item: { kind: "string" } }), "scalars");
  // A list of objects is cards, one per item.
  assert.equal(controlOf({ kind: "list", item: { kind: "object", fields: [] } }), "items");
  assert.equal(controlOf({ kind: "map", value: { kind: "string" } }), "yaml");
  assert.equal(controlOf(local), "object");
  assert.ok(formFirst(local));
  assert.ok(formFirst({ kind: "string" }));
  assert.ok(formFirst({ kind: "object", fields: [{ name: "providers", kind: "list", item: { kind: "object", fields: [] } }] }));
  assert.ok(!formFirst({ kind: "object", fields: [{ name: "jwks", kind: "any" }] }));
  assert.ok(formFirst({ kind: "list", item: { kind: "object", fields: [] } }));
  assert.ok(!formFirst({ kind: "list", item: { kind: "object", fields: [{ name: "x", kind: "any" }] } }));
});

test("fits a list of objects, and what's left out", () => {
  const ups: SchemaField = { kind: "list", item: { kind: "object", fields: [{ name: "id", kind: "string" }] } };
  assert.ok(fits(ups, parseYamlTree("- id: a\n- id: b\n")));
  assert.ok(!fits(ups, parseYamlTree("- a\n")));
  assert.ok(isUnset(undefined));
  assert.ok(isUnset({ t: "scalar", raw: "~" }));
  assert.ok(!isUnset({ t: "scalar", raw: "false" }));
});

test("shortDuration writes Go's durations as people do", () => {
  for (const [go, short] of [["15m0s", "15m"], ["1h0m0s", "1h"], ["1h30m0s", "1h30m"], ["1m30s", "1m30s"], ["30s", "30s"], ["0", "0"], ["720h0m0s", "720h"]]) {
    assert.equal(shortDuration(go), short, go);
  }
});

test("catalogue and problem keys", () => {
  assert.equal(catalogKey("upstreams.[]", "client_id"), "upstreams.[].client_id");
  assert.equal(catalogKey("", "lockout"), "lockout");
  assert.equal(problemKey(["upstreams", 0, "client_id"]), problemKey(["upstreams", "0", "client_id"]));
  assert.notEqual(problemKey(["a", "b"]), problemKey(["a.b"]));
});

test("fits: a value of another shape shows as YAML", () => {
  assert.ok(fits({ kind: "bool" }, { t: "scalar", raw: "true" }));
  assert.ok(fits({ kind: "bool" }, undefined));
  assert.ok(!fits({ kind: "bool" }, { t: "list", items: [] }));
  assert.ok(fits(local, { t: "scalar", raw: "" }));
  assert.ok(!fits(local, { t: "list", items: [] }));
  assert.ok(!fits({ kind: "list", item: { kind: "string" } }, parseYamlTree("- a: 1\n")));
});

test("startValue: what the realm uses for a value, empty for an object", () => {
  const eff = parseYamlTree("enabled: true\nsignup: invite\nsignup_domains: []\nlockout: 15m0s\nemail_code:\n  enabled: false\n");
  assert.deepEqual(startValue({ kind: "duration" }, getAt(eff, ["lockout"])), { t: "scalar", raw: "15m0s" });
  assert.deepEqual(startValue({ kind: "list", item: { kind: "string" } }, getAt(eff, ["signup_domains"])), { t: "list", items: [] });
  assert.deepEqual(startValue(local.fields![4], getAt(eff, ["email_code"])), { t: "map", entries: [] });
  assert.deepEqual(startValue({ kind: "bool" }, undefined), { t: "scalar", raw: "false" });
  assert.deepEqual(startValue({ kind: "string" }, undefined), { t: "scalar", raw: '""' });
  assert.deepEqual(startValue({ kind: "int" }, undefined), { t: "scalar", raw: "" });
  // A list whose absence means "all of them" starts from all of them, not from an empty list.
  const algs: SchemaField = { kind: "list", item: { kind: "string" }, unset: ["RS256", "ES256"] };
  const all = { t: "list", items: [{ t: "scalar", raw: "RS256" }, { t: "scalar", raw: "ES256" }] };
  assert.deepEqual(startValue(algs, undefined), all);
  assert.deepEqual(startValue(algs, { t: "list", items: [] }), all);
  assert.deepEqual(startValue(algs, { t: "list", items: [{ t: "scalar", raw: "EdDSA" }] }), { t: "list", items: [{ t: "scalar", raw: "EdDSA" }] });
});

test("isDuration and validValue check values lightly", () => {
  for (const s of ["0", "10m", "1h30m", "1.5h", "300ms", "-5s", "2h45m10s"]) assert.ok(isDuration(s), s);
  for (const s of ["10", "m", "1d", "1 h", "h1"]) assert.ok(!isDuration(s), s);
  assert.ok(validValue("int", "12"));
  assert.ok(!validValue("int", "1.5"));
  assert.ok(validValue("float", "0.5"));
  assert.ok(!validValue("float", "x"));
  assert.ok(validValue("int", "${PORT}"));
  assert.ok(validValue("duration", ""));
  assert.ok(!validValue("duration", "10"));
});

test("summarize flattens a setting for its row", () => {
  assert.deepEqual(summarize("{enabled: true, signup: invite}"), [
    { path: "enabled", value: "true" },
    { path: "signup", value: "invite" },
  ]);
  assert.deepEqual(summarize("http://localhost:8080"), [{ path: "", value: "http://localhost:8080" }]);
  assert.deepEqual(summarize("console:\n  access: {emails: [a@example.com, b@example.com]}\n  require_mfa: false\n"), [
    { path: "console.access.emails", value: "a@example.com, b@example.com" },
    { path: "console.require_mfa", value: "false" },
  ]);
  assert.deepEqual(summarize("- client_id: cairn\n  name: Cairn\n- client_id: notes\n"), [{ path: "", value: "cairn, notes" }]);
  assert.deepEqual(summarize("password: '[redacted]'\nhost: \"\"\n"), [{ path: "password", value: "[redacted]" }]);
  assert.deepEqual(summarize(""), []);
  assert.equal(summarize("a: &x 1\nb: *x\n"), null);
});
