import assert from "node:assert/strict";
import { test } from "node:test";
import { describeSubscription, eventGroup, eventLabel, eventTone, groupEvents, humanizeEvent, typeEvent, webhookTypeLabel, webhookTypeTone } from "../src/admin/events.ts";
import {
  anyAuditFilter,
  auditFiltersFrom,
  auditQuery,
  auditRange,
  dayStart,
  durationParts,
  factMatches,
  flatFacts,
  itemName,
  noAuditFilters,
  parseYaml,
  redactedCount,
  diffLineKind,
  sectionOfKey,
  settingOrigin,
  settingTarget,
  settingText,
  topLevelBlocks,
} from "../src/admin/opsMath.ts";

const catalog: Record<string, string> = { "admin.ops.event.login": "Signed in", "admin.ops.event.login_failed": "Sign-in failed" };
const t = (k: string) => catalog[k] ?? k;

test("event labels, tones and groups", () => {
  assert.equal(eventLabel("login", t), "Signed in");
  // Not in the catalog yet: readable all the same.
  assert.equal(eventLabel("brand_new_thing", t), "Brand new thing");
  assert.equal(humanizeEvent("user.created"), "User created");
  assert.equal(eventTone("login_failed"), "danger");
  assert.equal(eventTone("refresh_reuse_detected"), "danger");
  assert.equal(eventTone("user_disabled"), "danger");
  assert.equal(eventTone("mfa_reset"), "warning");
  assert.equal(eventTone("client_deleted"), "warning");
  assert.equal(eventTone("impersonation_started"), "info");
  assert.equal(eventTone("login"), "success");
  assert.equal(eventTone("client_updated"), "neutral");
  assert.equal(eventGroup("login_failed"), "signin");
  assert.equal(eventGroup("account_locked_out"), "signin");
  assert.equal(eventGroup("account_deleted"), "users");
  assert.equal(eventGroup("passkey_added"), "mfa");
  assert.equal(eventGroup("role_assigned"), "access");
  assert.equal(eventGroup("role_created"), "apps");
  assert.equal(eventGroup("directory_synced"), "integrations");
  assert.equal(eventGroup("mystery"), "other");
  const groups = groupEvents(["login_failed", "login", "client_created", "mystery"], t);
  assert.deepEqual(
    groups.map((g) => [g.group, g.events.map((e) => e.name)]),
    [
      ["signin", ["login_failed", "login"]], // by label: "Sign-in failed" < "Signed in"
      ["apps", ["client_created"]],
      ["other", ["mystery"]],
    ],
  );
});

test("audit filters in the hash query", () => {
  const f = auditFiltersFrom({ event: "login", ip: " 10.0.0.1 ", since: "2026-12-17", until: "17/12/2026", other: "x" });
  assert.deepEqual(f, { ...noAuditFilters, event: "login", ip: "10.0.0.1", since: "2026-12-17" });
  assert.deepEqual(auditQuery(f), { event: "login", user_id: undefined, client_id: undefined, ip: "10.0.0.1", since: "2026-12-17", until: undefined });
  assert.equal(anyAuditFilter(f), true);
  assert.equal(anyAuditFilter(noAuditFilters), false);
  // Round trip: the query a filter set makes reads back as the same filters.
  const q: Record<string, string> = {};
  for (const [k, v] of Object.entries(auditQuery(f))) if (v) q[k] = v;
  assert.deepEqual(auditFiltersFrom(q), f);
});

test("audit date range covers whole local days", () => {
  assert.equal(dayStart("nope"), undefined);
  const start = dayStart("2026-12-17")!;
  assert.equal(new Date(start * 1000).getHours(), 0);
  const r = auditRange({ ...noAuditFilters, since: "2026-12-17", until: "2026-12-17" });
  assert.equal(r.since, start);
  assert.equal(r.until, dayStart("2026-12-18"));
  assert.deepEqual(auditRange(noAuditFilters), { since: undefined, until: undefined });
});

test("durations", () => {
  assert.deepEqual(durationParts(8), { n: 8, unit: "s" });
  assert.deepEqual(durationParts(900), { n: 15, unit: "min" });
  assert.deepEqual(durationParts(3600 * 5), { n: 5, unit: "h" });
  assert.deepEqual(durationParts(86400 * 3), { n: 3, unit: "d" });
  assert.deepEqual(durationParts(-4), { n: 0, unit: "s" });
});

const doc = `issuer: http://localhost:8080
listen: 127.0.0.1:8080
signing:
    algorithms: []
    default: ES256
upstreams:
    - id: google
      client_secret: '[redacted]'
      scopes:
        - openid
        - email
      claims:
        sub: ""
        email: mail
    - id: corp
      trust_email: false
lockout:
    max_failures: 5
    window: 15m0s
groups: []
note: |
    two
    lines
secret_key_file: '[redacted]'
`;

test("settings YAML: blocks, sections, facts", () => {
  const blocks = topLevelBlocks(doc);
  assert.deepEqual(
    blocks.map((b) => b.key),
    ["issuer", "listen", "signing", "upstreams", "lockout", "groups", "note", "secret_key_file"],
  );
  assert.equal(sectionOfKey("lockout"), "security");
  assert.equal(sectionOfKey("upstreams"), "sign_in");
  assert.equal(sectionOfKey("sms"), "messaging");
  assert.equal(sectionOfKey("unheard_of"), "other");
  assert.equal(redactedCount(doc), 2);
  const v = parseYaml(doc) as Record<string, unknown>;
  assert.equal(v.listen, "127.0.0.1:8080");
  assert.equal(v.note, "two\nlines");
  assert.deepEqual(v.groups, "[]");
  const ups = v.upstreams as Record<string, unknown>[];
  assert.equal(ups.length, 2);
  assert.deepEqual(ups[0].scopes, ["openid", "email"]);
  assert.equal(itemName(ups[1] as never, 1), "corp");
  assert.deepEqual(flatFacts(ups[0] as never), [
    { path: "id", value: "google" },
    { path: "client_secret", value: "[redacted]", secret: true },
    { path: "scopes", value: "openid, email" },
    { path: "claims.email", value: "mail" },
  ]);
  assert.deepEqual(flatFacts(ups[1] as never, "", true), [{ path: "id", value: "corp" }]);
  assert.deepEqual(flatFacts(v.signing as never, "signing"), [{ path: "signing.default", value: "ES256" }]);
  assert.equal(factMatches({ path: "lockout.window", value: "15m0s" }, "WINDOW"), true);
  assert.equal(factMatches({ path: "lockout.window", value: "15m0s" }, "15m"), true);
  assert.equal(factMatches({ path: "lockout.window", value: "15m0s" }, "issuer"), false);
});

test("webhook event types take their audit event's label", () => {
  assert.equal(typeEvent("user.created"), "user_created");
  assert.equal(typeEvent("login.succeeded"), "login");
  assert.equal(webhookTypeLabel("login.succeeded", t), "Signed in");
  assert.equal(webhookTypeLabel("login.failed", t), "Sign-in failed");
  assert.equal(webhookTypeLabel("brand.new", t), "Brand new");
  assert.equal(webhookTypeTone("login.failed"), "danger");
  const known = [
    { name: "login", webhook_type: "login.succeeded" },
    { name: "login_failed", webhook_type: "login.failed" },
    { name: "user_created", webhook_type: "user.created" },
    { name: "user_disabled", webhook_type: "user.disabled" },
    { name: "code_issued", webhook_type: "" },
  ];
  assert.deepEqual(describeSubscription(["*"], t, known), { all: true, groups: [], types: [], count: 0 });
  assert.deepEqual(describeSubscription(["login.succeeded", "login.failed", "user.created"], t, known), { all: false, groups: ["signin"], types: ["User created"], count: 3 });
  // Without the catalog of types, each is listed.
  assert.deepEqual(describeSubscription(["login.failed", "login.succeeded"], t).types, ["Sign-in failed", "Signed in"]);
});

test("editable settings: origin, target, text, diff lines", () => {
  assert.equal(settingOrigin({ source: "default", scope: "shared" }, true), "default");
  assert.equal(settingOrigin({ source: "realm", scope: "shared" }, true), "realm");
  assert.equal(settingOrigin({ source: "top", scope: "shared" }, true), "inherited");
  assert.equal(settingOrigin({ source: "top", scope: "server" }, true), "server");
  assert.equal(settingOrigin({ source: "top", scope: "shared" }, false), "file");

  assert.deepEqual(settingTarget({ source: "top", scope: "shared" }, false), { at: "top", choose: false });
  assert.deepEqual(settingTarget({ source: "top", scope: "server" }, true), { at: "top", choose: false });
  assert.deepEqual(settingTarget({ source: "default", scope: "realm" }, true), { at: "realm", choose: false });
  assert.deepEqual(settingTarget({ source: "top", scope: "shared" }, true), { at: "top", choose: true });
  assert.deepEqual(settingTarget({ source: "default", scope: "shared" }, true), { at: "realm", choose: true });

  assert.equal(settingText({ realm_yaml: "a: 1\n", top_yaml: "a: 2\n" }, "realm"), "a: 1\n");
  assert.equal(settingText({ top_yaml: "a: 2\n" }, "realm"), "");

  assert.deepEqual(
    ["--- f", "+++ f (edited)", "@@ -1 +1 @@", "+a", "-b", " c"].map(diffLineKind),
    ["file", "file", "hunk", "add", "remove", "context"],
  );
});
