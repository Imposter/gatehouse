// Run with: npm test (node --test; Node strips the TypeScript types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { covers, entityPath, query } from "../src/admin/paths.ts";

test("console levels", () => {
  assert.ok(covers("admin", "operator"));
  assert.ok(covers("operator", "operator"));
  assert.ok(covers("operator", "viewer"));
  assert.ok(!covers("viewer", "operator"));
  assert.ok(!covers("operator", "admin"));
});

test("entity paths", () => {
  assert.equal(entityPath("client"), "/admin/api/v1/clients");
  assert.equal(entityPath("client", "my app"), "/admin/api/v1/clients/my%20app");
  assert.equal(entityPath("client", "svc", "/secret"), "/admin/api/v1/clients/svc/secret");
  assert.equal(entityPath("role", "editor"), "/admin/api/v1/roles/editor");
  // Resources are named by URL: a query parameter, not a path segment.
  assert.equal(entityPath("resource"), "/admin/api/v1/resources");
  assert.equal(entityPath("resource", "https://api.example.com/v1?x=1"), "/admin/api/v1/resource?url=https%3A%2F%2Fapi.example.com%2Fv1%3Fx%3D1");
  assert.equal(entityPath("resource", "https://api.example.com", "/secret"), "/admin/api/v1/resource/secret?url=https%3A%2F%2Fapi.example.com");
});

test("queries leave out empty parameters", () => {
  assert.equal(query({}), "");
  assert.equal(query({ event: "", user_id: undefined }), "");
  assert.equal(query({ event: "login_succeeded", before: 42 }), "?event=login_succeeded&before=42");
});
