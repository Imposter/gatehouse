import { createContext, useContext, type ReactNode } from "react";
import type { ConfigProblem } from "./api/ops";
import type { FieldOption, SchemaField } from "./settingsForm";

// The configuration's words in the page's language (GET /settings/words, from
// ui/locales/config): each field's label and help, and each option's, by catalogue key. The
// schema carries the English, which stands in for any word the page's language lacks.

type Words = Record<string, string>;

const WordsCtx = createContext<Words>({});

export function WordsProvider({ words, children }: { words?: Words; children: ReactNode }) {
  return <WordsCtx.Provider value={words ?? {}}>{children}</WordsCtx.Provider>;
}

/** A field's and an option's words, by catalogue key, in the page's language. */
export function useFieldWords() {
  const w = useContext(WordsCtx);
  return {
    label: (key: string, f: SchemaField) => w[`field.${key}.label`] || f.label || f.name || key,
    help: (key: string, f: SchemaField) => w[`field.${key}.help`] || f.help || "",
    option: (key: string, o: FieldOption) => ({ label: w[`option.${key}.${o.value}.label`] || o.label || o.value, help: w[`option.${key}.${o.value}.help`] || o.help }),
  };
}

type T = (key: string, values?: Record<string, string>) => string;

/** A problem's path as the file writes it: upstreams[0].client_id. */
export function problemPath(p: ConfigProblem): string {
  return p.path.reduce<string>((s, step) => (typeof step === "number" ? `${s}[${step}]` : s ? `${s}.${step}` : step), "");
}

/** What a problem says, in the page's language; one the server can't place by code keeps its English. */
export function problemText(t: T, p: ConfigProblem): string {
  switch (p.code) {
    case "unknown_field": {
      const s = t("admin.ops.set.problem.unknown_field", { field: p.field ?? String(p.path[p.path.length - 1] ?? "") });
      return p.suggestion ? `${s} ${t("admin.ops.set.problem.did_you_mean", { name: p.suggestion })}` : s;
    }
    case "wrong_type":
      return p.want ? t(`admin.ops.set.problem.want.${p.want}`) : p.message;
    case "not_option":
      return t("admin.ops.set.problem.not_option");
    case "too_small":
      return p.limit ? t("admin.ops.set.problem.too_small", { limit: p.limit }) : p.message;
    case "too_large":
      return p.limit ? t("admin.ops.set.problem.too_large", { limit: p.limit }) : p.message;
  }
  // The realm is shown on its own.
  const realm = `realm ${p.realm}: `;
  return p.realm && p.message.startsWith(realm) ? p.message.slice(realm.length) : p.message;
}
