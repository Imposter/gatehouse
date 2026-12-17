// Message lookup and the page's language, without the DOM or the built-in catalog, so that
// they can be tested on their own.

export type Messages = Record<string, string>;

export type Strings = (key: string, vars?: Record<string, string>) => string;

/**
 * Builds the lookup for a locale from message layers, the most specific last (built-in
 * English, the catalog, a theme's strings, its strings for this locale). A plural message
 * ("id#one", "id#other", ...) is picked with Intl.PluralRules for vars.n.
 */
export function lookup(locale: string, ...layers: (Messages | undefined)[]): Strings {
  const stack = layers.filter((l): l is Messages => !!l);
  const find = (key: string): string | undefined => {
    for (let i = stack.length - 1; i >= 0; i--) {
      const v = stack[i][key];
      if (v !== undefined) return v;
    }
    return undefined;
  };
  let rules: Intl.PluralRules | undefined;
  const pluralForm = (n: number) => {
    if (!rules) {
      try {
        rules = new Intl.PluralRules(locale);
      } catch {
        rules = new Intl.PluralRules("en");
      }
    }
    return rules.select(n);
  };
  return (key, vars) => {
    let s = find(key);
    if (s === undefined && vars?.n !== undefined && find(`${key}#other`) !== undefined) {
      s = find(`${key}#${pluralForm(Number(vars.n))}`) ?? find(`${key}#other`);
    }
    s ??= key;
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(v);
    return s;
  };
}

// The page's language. Gatehouse picks it (the app's ui_locales, the user's saved choice,
// the language picker's cookie, Accept-Language, the default) and writes it into the page:
// <html lang dir data-gh-locales data-gh-locale-source data-gh-catalog [data-gh-picker]>.

export interface Boot {
  locale: string;
  dir: "ltr" | "rtl";
  /** The languages offered, the default first. */
  locales: string[];
  /** Where the language came from: ui_locales, user, cookie, browser or default. */
  source: string;
  catalog?: string;
  picker: boolean;
}

/** What readBoot needs of <html>. */
export interface BootRoot {
  lang: string;
  dir: string;
  dataset: Record<string, string | undefined>;
}

export function readBoot(root: BootRoot): Boot {
  const d = root.dataset;
  const locale = root.lang || "en";
  return {
    locale,
    dir: root.dir === "rtl" ? "rtl" : "ltr",
    locales: (d.ghLocales ?? locale).split(" ").filter(Boolean),
    source: d.ghLocaleSource ?? "default",
    catalog: d.ghCatalog,
    picker: d.ghPicker !== undefined,
  };
}
