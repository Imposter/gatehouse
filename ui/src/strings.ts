import en from "../locales/en.json";
import { lookup, type Messages, type Strings } from "./messages";

// The UI's text. Messages come from the page's catalog (ui/locales/<tag>.json, served by
// Gatehouse), then the built-in English. A theme overrides any message through its
// "strings" (every language) and "locale_strings" (one language). Messages may hold {name}
// placeholders; one that depends on a number has an entry per plural form (messages.ts).

export type { Strings };

export const defaults: Messages = en;

/** The lookup for a locale over message layers, the most specific last. */
export function makeStrings(locale = "en", ...layers: (Messages | undefined)[]): Strings {
  return lookup(locale, defaults, ...layers);
}
