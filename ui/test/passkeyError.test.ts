// Run with: npm test (node --test; Node strips the TypeScript types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { PasskeyError, passkeyErrorCode, passkeyStep } from "../src/passkeyError.ts";

// What each kind of passkey prompt rejection becomes on screen (the error.* key).
const cases: { what: string; err: unknown; get: string; create: string }[] = [
  { what: "browser cancel (DOMException NotAllowedError)", err: new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"), get: "passkey_cancelled", create: "passkey_cancelled" },
  { what: "AbortError", err: new DOMException("aborted", "AbortError"), get: "passkey_cancelled", create: "passkey_cancelled" },
  {
    // Bitwarden: its NotAllowedError crosses a message channel, losing the name. The page
    // script rebuilds a plain Error and copies the message onto it.
    what: "Bitwarden cancel (plain Error, NotAllowedError's message)",
    err: Object.assign(new Error(), { message: "The operation either timed out or was not allowed." }),
    get: "passkey_cancelled",
    create: "passkey_cancelled",
  },
  { what: "plain Error('cancelled')", err: new Error("cancelled"), get: "passkey_cancelled", create: "passkey_cancelled" },
  { what: "cross-realm-style object", err: { name: "NotAllowedError", message: "x" }, get: "passkey_cancelled", create: "passkey_cancelled" },
  { what: "already registered", err: new DOMException("excluded", "InvalidStateError"), get: "passkey_failed", create: "passkey_exists" },
  { what: "unusual extension error", err: { name: "BitwardenFido2Error", message: "Something went wrong." }, get: "passkey_failed", create: "passkey_failed" },
  { what: "empty Error", err: new Error(), get: "passkey_failed", create: "passkey_failed" },
  { what: "a string", err: "nope", get: "passkey_failed", create: "passkey_failed" },
  { what: "undefined", err: undefined, get: "passkey_failed", create: "passkey_failed" },
  { what: "SecurityError", err: new DOMException("rp id", "SecurityError"), get: "passkey_failed", create: "passkey_failed" },
];

for (const c of cases) {
  for (const ceremony of ["get", "create"] as const) {
    test(`${ceremony}: ${c.what}`, async () => {
      const warn = console.warn;
      console.warn = () => {};
      try {
        await passkeyStep(ceremony, () => Promise.reject(c.err));
        assert.fail("no error");
      } catch (e) {
        assert.ok(e instanceof PasskeyError);
        assert.equal(passkeyErrorCode(e), c[ceremony]);
      } finally {
        console.warn = warn;
      }
    });
  }
}

test("a prompt that throws synchronously is a passkey error too", async () => {
  const warn = console.warn;
  console.warn = () => {};
  try {
    await assert.rejects(passkeyStep("get", () => { throw new TypeError("bad options"); }), (e) => passkeyErrorCode(e) === "passkey_failed");
  } finally {
    console.warn = warn;
  }
});

test("other errors are not passkey errors", () => {
  assert.equal(passkeyErrorCode(new Error("network")), undefined);
  assert.equal(passkeyErrorCode({ name: "NotAllowedError" }), undefined);
});

test("a successful prompt passes its result through", async () => {
  assert.equal(await passkeyStep("get", async () => 42), 42);
});
