// Run with: npm test (node --test; Node strips the TypeScript types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { lookup, readBoot } from "../src/messages.ts";

const en = { "a.title": "Hello {name}", "left#one": "{n} code left", "left#other": "{n} codes left", plain: "Plain" };

test("placeholders and fallbacks", () => {
  const t = lookup("en", en);
  assert.equal(t("a.title", { name: "Ada" }), "Hello Ada");
  assert.equal(t("missing"), "missing");
});

test("layers: the most specific wins, English underneath", () => {
  const de = { "a.title": "Hallo {name}" };
  const theme = { plain: "Themed" };
  const themeDe = { plain: "Thema" };
  assert.equal(lookup("de", en, de)("a.title", { name: "Ada" }), "Hallo Ada");
  assert.equal(lookup("de", en, de)("plain"), "Plain");
  assert.equal(lookup("de", en, de, theme)("plain"), "Themed");
  assert.equal(lookup("de", en, de, theme, themeDe)("plain"), "Thema");
});

test("plural forms follow the locale's rules", () => {
  const t = lookup("en", en);
  assert.equal(t("left", { n: "1" }), "1 code left");
  assert.equal(t("left", { n: "3" }), "3 codes left");
  const ar = { "left#zero": "z {n}", "left#one": "o", "left#two": "t", "left#few": "f {n}", "left#many": "m {n}", "left#other": "x {n}" };
  const ta = lookup("ar", en, ar);
  assert.equal(ta("left", { n: "0" }), "z 0");
  assert.equal(ta("left", { n: "2" }), "t");
  assert.equal(ta("left", { n: "5" }), "f 5");
  assert.equal(ta("left", { n: "11" }), "m 11");
  assert.equal(ta("left", { n: "100" }), "x 100");
  // A form the catalog lacks falls back to other.
  const ja = lookup("ja", en, { "left#other": "残り{n}" });
  assert.equal(ja("left", { n: "1" }), "残り1");
});

test("the page's language from <html>", () => {
  const b = readBoot({
    lang: "ar",
    dir: "rtl",
    dataset: { ghLocales: "en ar de", ghLocaleSource: "cookie", ghCatalog: "/ui/locales/ar.json?v=1", ghPicker: "" },
  });
  assert.deepEqual(b, { locale: "ar", dir: "rtl", locales: ["en", "ar", "de"], source: "cookie", catalog: "/ui/locales/ar.json?v=1", picker: true });
  const plain = readBoot({ lang: "", dir: "", dataset: {} });
  assert.deepEqual(plain, { locale: "en", dir: "ltr", locales: ["en"], source: "default", catalog: undefined, picker: false });
});
