// Run with: npm test (node --test; Node strips the TypeScript types).
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  accessMode,
  applyKind,
  changedKeys,
  clean,
  clientKind,
  clientProblems,
  countBySection,
  filtersFromQuery,
  GRANT,
  grantShorts,
  matchesFilters,
  newClient,
  parseSpec,
  CLIENT_SECTIONS,
  problemSummary,
  queryFromFilters,
  ROLE_SECTIONS,
  redirectURIProblem,
  resourceProblems,
  roleProblems,
} from "../src/admin/pages/appsForm.ts";

test("in-app sign-in follows the server's rules", () => {
  const app = { client_id: "app", redirect_uris: ["com.example.app:/cb"], first_party: true, in_app_sign_in: true, access: { any_user: true } };
  const k = (o: object) => keys(clientProblems({ ...app, ...o }));
  assert.deepEqual(k({ passkey_origins: ["https://example.com", "android:apk-key-hash:" + "A".repeat(43)] }), {});
  assert.equal(k({ first_party: false }).in_app_sign_in, "in_app_first_party");
  assert.equal(k({ backchannel_logout_uri: "https://a.example/out", backchannel_logout_session_required: true }).in_app_sign_in, "in_app_logout_session");
  assert.equal(k({ in_app_sign_in: false, passkey_origins: ["https://example.com"] }).in_app_sign_in, "needs_in_app");
  assert.equal(k({ passkey_origins: ["https://example.com/", "android:apk-key-hash:AA:BB"] })["passkey_origins.1"], "passkey_origin");
  assert.equal(applyKind(app, "service").in_app_sign_in, undefined);

  const cert = Array(32).fill("AB").join(":");
  assert.deepEqual(k({ attestation: { mode: "report", apple_app_ids: ["ABCDE12345.com.example.app"], android_packages: ["com.example.app"], android_certificates: [cert, cert.replaceAll(":", "").toLowerCase()] } }), {});
  assert.deepEqual(k({ attestation: { jwks_uri: "https://a.example/jwks" } }), {});
  assert.equal(k({ attestation: {} }).attestation, "attestation_source");
  assert.equal(k({ attestation: { android_packages: ["com.example.app"] } }).attestation, "attestation_source");
  assert.equal(k({ attestation: { apple_app_ids: ["com.example.app"] } })["attestation.apple_app_ids.0"], "apple_app_id");
  assert.equal(k({ attestation: { android_packages: ["app"], android_certificates: ["AB"] } })["attestation.android_certificates.0"], "android_certificate");
  assert.equal(k({ in_app_sign_in: false, attestation: { apple_app_ids: ["ABCDE12345.com.example.app"] } }).in_app_sign_in, "needs_in_app");
  assert.equal(applyKind(app, "device").in_app_sign_in, undefined);
});

const keys = (o: Record<string, { key: string }>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, v.key]));

test("redirect URIs follow the server's rule", () => {
  for (const ok of ["https://app.example.com/cb", "http://127.0.0.1:8080/cb", "http://localhost/cb", "http://[::1]:9/cb", "com.example.app:/cb"]) {
    assert.equal(redirectURIProblem(ok), undefined, ok);
  }
  assert.equal(redirectURIProblem("http://staging.acme.com/callback")?.key, "http_loopback");
  assert.equal(redirectURIProblem("https://app.example.com/cb#x")?.key, "fragment");
  assert.equal(redirectURIProblem("https://*.example.com/cb")?.key, "wildcard");
  assert.equal(redirectURIProblem("https://u:p@example.com/cb")?.key, "wildcard");
  assert.equal(redirectURIProblem("myapp:/cb")?.key, "custom_scheme");
  assert.equal(redirectURIProblem("/cb")?.key, "not_absolute");
  assert.equal(redirectURIProblem("  ")?.key, "empty");
});

test("a client's kind comes from its grants and authentication", () => {
  assert.equal(clientKind({}), "public"); // the defaults: code and refresh, no secret
  assert.equal(clientKind({}, true), "web"); // a configured client with a secret
  assert.equal(clientKind({ token_endpoint_auth_method: "private_key_jwt" }), "web");
  assert.equal(clientKind({ grant_types: [GRANT.credentials], token_endpoint_auth_method: "client_secret_basic" }), "service");
  assert.equal(clientKind({ grant_types: [GRANT.device, GRANT.refresh] }), "device");
  assert.equal(clientKind({ grant_types: [GRANT.ciba], token_endpoint_auth_method: "client_secret_post" }), "web");
});

test("choosing a kind sets grants and authentication, and clears what doesn't fit", () => {
  const s = applyKind({ client_id: "x", redirect_uris: ["https://a.example/cb"], first_party: true, access: { any_user: true } }, "service");
  assert.deepEqual(s.grant_types, [GRANT.credentials]);
  assert.equal(s.token_endpoint_auth_method, "client_secret_basic");
  assert.equal(s.redirect_uris, undefined);
  assert.equal(s.first_party, undefined);
  assert.equal(applyKind({ token_endpoint_auth_method: "private_key_jwt" }, "service").token_endpoint_auth_method, "private_key_jwt");
  assert.equal(applyKind({}, "public").token_endpoint_auth_method, "none");
});

test("a new web client needs an ID and a redirect URI", () => {
  const s = newClient("web");
  assert.deepEqual(keys(clientProblems(s, { create: true })), { client_id: "required", redirect_uris: "redirect_required", "redirect_uris.0": "empty" });
  const ok = { ...s, client_id: "acme-web", redirect_uris: ["https://app.acme.com/cb"] };
  assert.deepEqual(clientProblems(ok, { create: true }), {});
  assert.equal(clientProblems({ ...ok, client_id: "https://x" }, { create: true }).client_id.key, "client_id_url");
  assert.equal(clientProblems({ ...ok, client_id: "-bad" }, { create: true }).client_id.key, "client_id");
  // An existing client's ID isn't checked: it can't change.
  assert.equal(clientProblems({ ...ok, client_id: "" }).client_id, undefined);
});

test("the server's grant and authentication rules", () => {
  const base = { client_id: "c", access: { any_user: true } };
  const k = (s: object) => keys(clientProblems(s));
  assert.equal(k({ ...base, grant_types: [GRANT.refresh] }).grant_types, "refresh_alone");
  assert.equal(k({ ...base, grant_types: [] }).grant_types, "no_grant");
  assert.equal(k({ ...base, grant_types: [GRANT.code, GRANT.code], redirect_uris: ["https://a.example/cb"] }).grant_types, "grant_twice");
  const svc = { client_id: "s", grant_types: [GRANT.credentials] };
  assert.equal(k({ ...svc, token_endpoint_auth_method: "none" }).token_endpoint_auth_method, "credentials_public");
  assert.equal(k({ ...svc, token_endpoint_auth_method: "client_secret_basic" }).resources, "credentials_resources");
  assert.deepEqual(k({ ...svc, token_endpoint_auth_method: "client_secret_basic", resources: ["https://api.example"] }), {});
  assert.equal(k({ ...svc, token_endpoint_auth_method: "private_key_jwt", resources: ["https://api.example"] }).jwks_uri, "needs_keys");
  assert.equal(k({ ...svc, token_endpoint_auth_method: "private_key_jwt", resources: ["https://api.example"], jwks_uri: "http://keys.example" }).jwks_uri, "jwks_uri");
  assert.equal(k({ ...svc, token_endpoint_auth_method: "client_secret_basic", resources: ["https://api.example"], jwks_uri: "https://keys.example" }).jwks_uri, "keys_for_method");
  assert.equal(k({ ...svc, token_endpoint_auth_method: "tls_client_auth", resources: ["https://api.example"] }).tls_identity, "tls_needed");
  assert.equal(
    k({ ...svc, token_endpoint_auth_method: "tls_client_auth", resources: ["https://api.example"], tls_client_auth_san_dns: "a", tls_client_auth_subject_dn: "CN=a" }).tls_identity,
    "tls_one",
  );
  assert.equal(k({ ...svc, token_endpoint_auth_method: "client_secret_basic", resources: ["https://api.example"], tls_client_auth_san_dns: "a" }).tls_identity, "tls_for_method");
  // Redirect URIs, PAR and first-party are for sign-in clients.
  assert.equal(k({ ...svc, token_endpoint_auth_method: "client_secret_basic", resources: ["r"], redirect_uris: ["https://a.example/cb"] }).redirect_uris, "redirect_needs_code");
  assert.equal(k({ ...svc, token_endpoint_auth_method: "client_secret_basic", resources: ["r"], first_party: true }).first_party, "first_party");
  assert.equal(k({ ...svc, token_endpoint_auth_method: "client_secret_basic", resources: ["r"], require_pushed_authorization_requests: true }).require_pushed_authorization_requests, "needs_code");
  // pkce: optional is for confidential clients with the authorization code grant.
  const web = { ...base, redirect_uris: ["https://a.example/cb"] };
  assert.deepEqual(k({ ...web, token_endpoint_auth_method: "client_secret_basic", pkce: "optional" }), {});
  assert.deepEqual(k({ ...web, token_endpoint_auth_method: "none", pkce: "required" }), {});
  assert.equal(k({ ...web, token_endpoint_auth_method: "none", pkce: "optional" }).pkce, "needs_confidential");
  assert.equal(k({ ...web, token_endpoint_auth_method: "client_secret_basic", pkce: "off" }).pkce, "pkce_value");
  assert.equal(k({ ...svc, token_endpoint_auth_method: "client_secret_basic", resources: ["r"], pkce: "optional" }).pkce, "needs_code");
});

test("access, logout, CIBA and token exchange rules", () => {
  const web = { client_id: "w", redirect_uris: ["https://a.example/cb"], token_endpoint_auth_method: "client_secret_basic" };
  const k = (s: object) => keys(clientProblems(s));
  assert.equal(k(web).access, "access_required");
  assert.equal(k({ ...web, access: {} }).access, "access_empty");
  assert.equal(k({ ...web, access: { groups: ["eng/platform"] } })["access.groups"], "group");
  assert.equal(k({ ...web, access: { subjects: ["12345"] } })["access.subjects"], "subject");
  assert.deepEqual(k({ ...web, access: { subjects: ["google:12345"], emails: ["a@b.example"], domains: ["@acme.com"] } }), {});
  const ok = { ...web, access: { any_user: true } };
  assert.equal(k({ ...ok, backchannel_logout_uri: "http://rp.example/logout" }).backchannel_logout_uri, "https");
  assert.equal(k({ ...ok, backchannel_logout_session_required: true }).backchannel_logout_session_required, "needs_logout_uri");
  assert.equal(k({ ...ok, ciba_require_mfa: true }).backchannel_token_delivery_mode, "needs_ciba");
  const ciba = { ...ok, grant_types: [GRANT.code, GRANT.ciba] };
  assert.equal(k({ ...ciba, backchannel_token_delivery_mode: "ping" }).backchannel_client_notification_endpoint, "required");
  assert.equal(k({ ...ciba, token_endpoint_auth_method: "none" }).token_endpoint_auth_method, "ciba_public");
  const ex = { ...ok, grant_types: [GRANT.code, GRANT.exchange] };
  assert.deepEqual(Object.keys(clientProblems(ex)).sort(), ["token_exchange.from_clients", "token_exchange.resources"]);
  assert.equal(k({ ...ok, token_exchange: { from_clients: ["a"] } })["token_exchange.from_clients"], "needs_exchange");
  assert.equal(k({ ...ok, organization: "always" }).organization, "organization");
  assert.equal(k({ ...ok, grant_types: [GRANT.code, GRANT.ciba], organization: "required" }).organization, "organization_code");
});

test("resources and roles", () => {
  assert.deepEqual(keys(resourceProblems({ url: "https://api.example", access: { any_user: true } }, { create: true })), {});
  assert.equal(resourceProblems({ url: "http://api.example" }, { create: true }).url.key, "https");
  assert.equal(resourceProblems({ url: "https://api.example?x=1" }, { create: true }).url.key, "resource_url_extra");
  assert.equal(resourceProblems({ url: "https://api.example" }).access.key, "access_required");
  assert.equal(resourceProblems({ access: { any_user: true }, introspection: {} })["introspection.client_id"].key, "required");
  assert.deepEqual(roleProblems({}, { create: true, name: "admin" }), {});
  assert.equal(roleProblems({}, { create: true, name: "bad name" }).name.key, "role_name");
  assert.equal(roleProblems({ includes: ["admin"] }, { self: "admin" }).includes.key, "includes_self");
  assert.equal(roleProblems({ groups: ["not a group"] })["rule.groups"].key, "group");
});

test("access modes", () => {
  assert.equal(accessMode(undefined), "none");
  assert.equal(accessMode({}), "none");
  assert.equal(accessMode({ any_user: true, emails: ["a@b.c"] }), "any");
  assert.equal(accessMode({ domains: ["acme.com"] }), "listed");
});

test("clean leaves out what the server leaves out, and keeps what it doesn't own", () => {
  const s = clean({
    client_id: " c ",
    name: "",
    redirect_uris: ["https://a.example/cb", "  ", ""],
    first_party: false,
    scopes: [],
    access: { emails: [], any_user: true },
    token_exchange: { from_clients: [], resources: [] },
    roles: { viewer: {} },
    claims: [{ claim: "flag", value: false }],
  });
  assert.deepEqual(s, { client_id: "c", redirect_uris: ["https://a.example/cb"], access: { any_user: true }, roles: { viewer: {} }, claims: [{ claim: "flag", value: false }] });
  // An empty rule stays, so the checks can say so.
  assert.deepEqual(clean({ access: {} }), { access: {} });
});

test("changed settings ignore blanks and key order", () => {
  const a = { client_id: "c", access: { any_user: true }, scopes: ["openid"] };
  assert.deepEqual(changedKeys(a, { scopes: ["openid"], access: { any_user: true }, client_id: "c", redirect_uris: [""] }), []);
  assert.deepEqual(changedKeys(a, { ...a, name: "New", scopes: ["openid", "email"] }), ["name", "scopes"]);
});

test("problems counted by section", () => {
  const c = countBySection({ client_id: { key: "x" }, "redirect_uris.1": { key: "x" }, redirect_uris: { key: "y" }, access: { key: "z" } }, { general: ["client_id", "name"], signin: ["redirect_uris"], access: ["access"], tokens: ["grant_types"] });
  assert.deepEqual(c, { general: 1, signin: 2, access: 1, tokens: 0 });
});

test("list filters round-trip through the hash query", () => {
  assert.deepEqual(filtersFromQuery({}), { q: "", source: "all" });
  assert.deepEqual(filtersFromQuery({ q: "acme", source: "problems" }), { q: "acme", source: "problems" });
  assert.deepEqual(filtersFromQuery({ source: "bogus" }), { q: "", source: "all" });
  assert.deepEqual(queryFromFilters({ q: " acme ", source: "all" }), { q: "acme", source: undefined });
  for (const f of [{ q: "x", source: "config" }, { q: "", source: "all" }]) {
    const q = Object.fromEntries(Object.entries(queryFromFilters(f)).filter(([, v]) => v !== undefined)) as Record<string, string>;
    assert.deepEqual(filtersFromQuery(q), f);
  }
  const row = { id: "acme-web", name: "Acme Web", source: "database" };
  assert.ok(matchesFilters(row, { q: "web", source: "all" }));
  assert.ok(matchesFilters(row, { q: "ACME W", source: "database" }));
  assert.ok(!matchesFilters(row, { q: "", source: "config" }));
  assert.ok(!matchesFilters(row, { q: "", source: "problems" }));
  assert.ok(matchesFilters({ ...row, problem: "bad" }, { q: "", source: "problems" }));
});

test("grant short names and the JSON view", () => {
  assert.deepEqual(grantShorts({}), ["code", "refresh"]);
  assert.deepEqual(grantShorts({ grant_types: [GRANT.ciba, GRANT.code, "x:custom"] }), ["code", "ciba", "x:custom"]);
  assert.deepEqual(parseSpec('{"a":1}').spec, { a: 1 });
  assert.equal(parseSpec("[1]").error, "not_object");
  assert.ok(parseSpec("{").error);
});

test("a left-out definition's problem reads as a short sentence", () => {
  const web = { grant_types: [GRANT.code], token_endpoint_auth_method: "client_secret_basic", access: { any_user: true } };
  const bad = { ...web, redirect_uris: ["https://a.example.com/cb", "http://staging.acme.com/cb"] };
  assert.deepEqual(problemSummary('client x: redirect URI "http://staging.acme.com/cb": http is allowed for loopback addresses only', clientProblems(bad), CLIENT_SECTIONS), { key: "redirect_https", n: 2 });
  assert.deepEqual(problemSummary("client x: theme acme is not defined", {}, CLIENT_SECTIONS), { key: "theme" });
  assert.deepEqual(problemSummary("client x: something new", {}, CLIENT_SECTIONS), { key: "other" });
  assert.deepEqual(problemSummary("", clientProblems({ ...web, redirect_uris: ["https://a.example.com/cb"], require_signed_request_object: true }), CLIENT_SECTIONS), { key: "keys" });
  assert.deepEqual(problemSummary("", clientProblems({ ...web, redirect_uris: ["https://a.example.com/cb"], groups_claim: "x" }), CLIENT_SECTIONS), { key: "section", section: "advanced" });
  assert.deepEqual(problemSummary('role a: includes "b", which is not defined', {}, ROLE_SECTIONS), { key: "role_missing" });
  assert.deepEqual(problemSummary("", roleProblems({ emails: ["nope"] }), ROLE_SECTIONS), { key: "section", section: "members" });
});
