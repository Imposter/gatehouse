import { createContext, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { Badge, Button, ChipsField, Field, FilterChips, IconButton, Icon, ListField, RadioCards, Select } from "./components";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import type { ConfigProblem } from "./api/ops";
import { redacted } from "./opsMath";
import {
  catalogKey,
  controlOf,
  fits,
  getAt,
  isUnset,
  itemLabel,
  keysOf,
  parseYamlTree,
  problemKey,
  scalarFor,
  setAt,
  shortDuration,
  startValue,
  textOf,
  textsOf,
  validValue,
  writeYamlTree,
  type FieldOption,
  type Path,
  type SchemaField,
  type YNode,
} from "./settingsForm";
import { problemText, useFieldWords } from "./settingsWords";

// A setting's form, made from its shape (GET /settings/schema), over the YAML text of the
// editor: the form reads the text, and each change writes the text again. Every field the
// setting has is shown, with its words from the catalogue (in the page's language), what
// applies when it's left out, and the server's problems with it. A field set in the text is
// marked, and Reset takes it out of the text again. Rarely used fields fold under Advanced.

type Set = (path: Path, v: YNode | undefined) => void;

const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** The tree of a text, or why the form can't read it. */
export function readTree(text: string): { tree?: YNode; error?: string } {
  try {
    return { tree: parseYamlTree(text) };
  } catch (e) {
    return { error: errorText(e) };
  }
}

/** A sentence with a command in it, the command as code that reads left to right in any locale. */
function withCommand(text: string, command: string): ReactNode {
  const i = text.indexOf(command);
  if (i < 0) return text;
  return (
    <>
      {text.slice(0, i)}
      <code dir="ltr" className="font-mono">
        {command}
      </code>
      {text.slice(i + command.length)}
    </>
  );
}

/** Help text, with its `code` spans as code that reads left to right in any locale. */
export function HelpText({ text }: { text: string }) {
  if (!text) return null;
  return (
    <p className="m-0 text-[0.8125rem] text-muted-foreground">
      {text.split(/(`[^`]+`)/).map((part, i) =>
        part.length > 2 && part.startsWith("`") && part.endsWith("`") ? (
          <code key={i} dir="ltr" className="font-mono text-xs">
            {part.slice(1, -1)}
          </code>
        ) : (
          part
        ),
      )}
    </p>
  );
}

/** Tells the form which of its inline YAML fields don't read now (by an ID of each). */
const BrokenContext = createContext<(id: string, broken: boolean) => void>(() => {});

/** What every field of one form shares. */
interface FormCtx {
  /** The setting's key. */
  root: string;
  /** What applies now (the effective settings under the key), for what a left-out field means. */
  eff?: YNode;
  set: Set;
  /** The server's problems, by the field's path from the top of the file. */
  problems: Map<string, ConfigProblem[]>;
  /** A top-level setting's name in the page's language. */
  settingTitle: (key: string) => string;
}

const Ctx = createContext<FormCtx>({ root: "", set: () => {}, problems: new Map(), settingTitle: (k) => k });

export interface SettingFormProps {
  name: string;
  schema: SchemaField;
  text: string;
  onText: (s: string) => void;
  effective: string;
  /** The check's problems with the change, placed under their fields. */
  problems?: ConfigProblem[];
  settingTitle?: (key: string) => string;
  /** Gets how many inline YAML fields don't read: while one doesn't, the text holds that field's last value that did, and the editor waits. */
  onBroken?: (n: number) => void;
}

/** The form of a setting. */
export function SettingForm(props: SettingFormProps) {
  const broken = useRef(new Set<string>());
  const { onBroken } = props;
  const report = useRef((id: string, bad: boolean) => {
    const had = broken.current.size;
    if (bad) broken.current.add(id);
    else broken.current.delete(id);
    if (broken.current.size !== had) onBroken?.(broken.current.size);
  });
  return (
    <BrokenContext.Provider value={report.current}>
      <FormBody {...props} />
    </BrokenContext.Provider>
  );
}

function FormBody({ name, schema, text, onText, effective, problems = [], settingTitle = (k) => k }: SettingFormProps) {
  const { t } = useUI();
  const { tree, error } = readTree(text);
  if (!tree) {
    return (
      <p className="m-0 flex items-start gap-2 rounded-md bg-warning px-3 py-2 text-[0.8125rem] text-warning-foreground" role="note">
        <Icon name="warning" size={16} />
        {t("admin.ops.set.form.unreadable", { reason: error ?? "" })}
      </p>
    );
  }
  const byPath = new Map<string, ConfigProblem[]>();
  for (const p of problems) {
    const k = problemKey(p.path);
    byPath.set(k, [...(byPath.get(k) ?? []), p]);
  }
  const ctx: FormCtx = { root: name, eff: readTree(effective).tree, set: (path, v) => onText(writeYamlTree(setAt(tree, path, v))), problems: byPath, settingTitle };
  const control = controlOf(schema);
  return (
    <Ctx.Provider value={ctx}>
      {control === "object" ? (
        <ObjectFields field={schema} node={tree} path={[]} cat={name} />
      ) : (
        <FieldRow field={{ ...schema, name }} node={isUnset(tree) ? undefined : tree} path={[]} cat={name} bare />
      )}
    </Ctx.Provider>
  );
}

/**
 * An object's fields: every field it has (a secret's file field goes with the secret), the
 * ones most setups leave alone under Advanced, and keys Gatehouse doesn't know as YAML.
 */
function ObjectFields({ field, node, path, cat }: { field: SchemaField; node: YNode | undefined; path: Path; cat: string }) {
  const { t } = useUI();
  const { set } = useContext(Ctx);
  const known = field.fields ?? [];
  const present = keysOf(node);
  const paired = new Set(known.filter((f) => f.secret && f.file).map((f) => f.file!));
  const shown = known.filter((f) => f.name && !paired.has(f.name));
  const unknown = present.filter((k) => !known.some((f) => f.name === k));
  const basic = shown.filter((f) => !f.advanced);
  const advanced = shown.filter((f) => f.advanced);
  const row = (f: SchemaField) => (
    <FieldRow key={f.name} field={f} node={getAt(node, [f.name!])} path={[...path, f.name!]} cat={catalogKey(cat, f.name!)} sibling={node} parentDocs={field.docs ?? field.item?.docs} />
  );
  const advancedSet = advanced.some((f) => present.includes(f.name!) || (f.file && present.includes(f.file)));
  return (
    <div className="flex flex-col gap-4">
      {basic.map(row)}
      {unknown.map((k) => (
        <div key={k} className="flex items-start gap-2">
          <div className="min-w-0 flex-1">
            <InlineYaml label={k} node={getAt(node, [k])} onChange={(n) => set([...path, k], n)} hint={t("admin.ops.set.form.unknown")} />
            <Problems path={[...path, k]} />
          </div>
          <div className="pt-7">
            <IconButton small icon="close" label={t("admin.remove_named", { name: k })} onClick={() => set([...path, k], undefined)} />
          </div>
        </div>
      ))}
      {advanced.length > 0 && (
        <details className="group flex flex-col gap-4" open={advancedSet || undefined}>
          <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[0.8125rem] font-medium text-muted-foreground select-none hover:text-foreground">
            <Icon name="chevronRight" size={14} className="transition-transform group-open:rotate-90 rtl:-scale-x-100 rtl:group-open:rotate-90" />
            {t("admin.ops.set.form.advanced", { n: String(advanced.length) })}
          </summary>
          <div className="mt-3 flex flex-col gap-4 border-s-2 border-border-subtle ps-3">{advanced.map(row)}</div>
        </details>
      )}
    </div>
  );
}

/** The problems the server has with the field at path, in the page's language. */
function Problems({ path }: { path: Path }) {
  const { t } = useUI();
  const { root, problems } = useContext(Ctx);
  const here = problems.get(problemKey([root, ...path])) ?? [];
  if (!here.length) return null;
  return (
    <ul className="m-0 mt-1 flex list-none flex-col gap-1 p-0" role="alert">
      {here.map((p, i) => (
        <li key={i} className="flex items-start gap-1.5 text-[0.8125rem] text-destructive">
          <Icon name="alert" size={14} className="mt-0.5 shrink-0" />
          <span>
            {problemText(t, p)}
            {p.realm && <span className="text-muted-foreground"> · {t("admin.ops.set.problem.realm", { realm: p.realm })}</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** What applies when a field is left out: the realm's value now, else the catalogue's default. */
function leftOut(f: SchemaField, eff: YNode | undefined): string {
  if (eff?.t === "scalar" && !isUnset(eff) && textOf(eff) !== redacted) return f.kind === "duration" ? shortDuration(textOf(eff)) : textOf(eff);
  if (eff?.t === "list" && eff.items.length && eff.items.every((x) => x.t === "scalar")) return textsOf(eff).join(", ");
  if (f.unset?.length) return f.unset.join(", ");
  return f.default ?? "";
}

/**
 * One field: its label, key and help; whether the text sets it (with Reset); its control;
 * what applies when it's left out, its limits, what it needs and where it's documented; and
 * the server's problems with it.
 */
function FieldRow({ field: f, node, path, cat, sibling, bare, parentDocs }: { field: SchemaField; node: YNode | undefined; path: Path; cat: string; sibling?: YNode; bare?: boolean; parentDocs?: string }) {
  const { t } = useUI();
  const words = useFieldWords();
  const { root, eff, set, settingTitle } = useContext(Ctx);
  const id = useId();
  const label = words.label(cat, f);
  const help = words.help(cat, f);
  const key = f.name ?? root;
  const fileKey = f.secret && f.file ? f.file : undefined;
  const fileNode = fileKey ? getAt(sibling, [fileKey]) : undefined;
  const isSet = !isUnset(node) || !isUnset(fileNode);
  const effHere = getAt(eff, path);
  const fallback = leftOut(f, effHere);
  const changed = isSet && !(node?.t === "scalar" && f.default !== undefined && textOf(node) === f.default);
  const reset = () => {
    set(path, undefined);
    if (fileKey && !isUnset(fileNode)) set([...path.slice(0, -1), fileKey], undefined);
  };
  const control = controlOf(f);
  const box = control === "object" || control === "items";
  const bool = f.kind === "bool" && !f.secret && fits(f, node) && ["true", "false", ""].includes(textOf(node));
  const head = (
    <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
      <span id={id} className="text-sm leading-snug font-semibold">
        {label}
      </span>
      <code className="font-mono text-xs text-muted-foreground" dir="ltr">
        {key}
      </code>
      {changed && <Badge tone="info">{t("admin.ops.set.form.changed")}</Badge>}
      {f.restart && <Badge tone="warning">{t("admin.ops.set.restart")}</Badge>}
      {isSet && !bare && (
        <button type="button" className="ms-auto cursor-pointer border-0 bg-transparent p-0 text-xs font-medium text-primary hover:underline" aria-label={t("admin.ops.set.form.reset_named", { name: label })} onClick={reset}>
          {t("admin.ops.set.form.reset")}
        </button>
      )}
    </div>
  );
  const facts = <Facts field={f} fallback={isSet ? "" : fallback} settingTitle={settingTitle} docs={f.docs !== parentDocs} />;
  if (bool) {
    const on = isSet ? textOf(node) === "true" : fallback === "true";
    return (
      <div className="flex flex-col gap-1 border-t border-border-subtle pt-3 first:border-t-0 first:pt-0">
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            {head}
            <HelpText text={help} />
          </div>
          <Switch checked={on} onCheckedChange={(v) => set(path, { t: "scalar", raw: v ? "true" : "false" })} aria-labelledby={id} />
        </div>
        {facts}
        <Problems path={path} />
      </div>
    );
  }
  if (bare) {
    // The setting itself (a list, a value): the panel's header names it already.
    return (
      <div className="flex min-w-0 flex-col gap-2">
        <FieldControl field={f} node={node} path={path} cat={cat} label={label} fallback={fallback} sibling={sibling} />
        {facts}
        <Problems path={path} />
      </div>
    );
  }
  const body = (
    <>
      {head}
      <HelpText text={help} />
      <FieldControl field={f} node={node} path={path} cat={cat} label={label} fallback={fallback} sibling={sibling} />
      {facts}
      <Problems path={path} />
    </>
  );
  if (box) {
    return (
      <section aria-labelledby={id} className="flex min-w-0 flex-col gap-2 rounded-lg border border-border-subtle px-3.5 py-3">
        {body}
      </section>
    );
  }
  return <div className="flex min-w-0 flex-col gap-1.5 border-t border-border-subtle pt-3 first:border-t-0 first:pt-0">{body}</div>;
}

/** The line under a field: what applies when it's left out, its limits and unit, what it needs, and its documentation. */
function Facts({ field: f, fallback, settingTitle, docs }: { field: SchemaField; fallback: string; settingTitle: (k: string) => string; docs: boolean }) {
  const { t } = useUI();
  const parts: ReactNode[] = [];
  const code = (v: string) => (
    <code className="font-mono" dir="ltr">
      {v}
    </code>
  );
  const fill = (text: string, values: Record<string, ReactNode>) => {
    // A translated sentence with code in it: split it at the placeholders it had.
    const out: ReactNode[] = [];
    const re = /\{(\w+)\}/g;
    let last = 0;
    for (let m = re.exec(text); m; m = re.exec(text)) {
      out.push(text.slice(last, m.index), values[m[1]] ?? m[0]);
      last = m.index + m[0].length;
    }
    out.push(text.slice(last));
    return out;
  };
  // The sentence with its placeholders kept, to put code in their place.
  const kept = (k: string, ...names: string[]) => t(k, Object.fromEntries(names.map((n) => [n, `{${n}}`])));
  if (fallback && !f.secret) parts.push(fill(kept("admin.ops.set.form.when_unset", "value"), { value: code(fallback) }));
  if (f.min && f.max) parts.push(fill(kept("admin.ops.set.form.range", "min", "max"), { min: code(f.min), max: code(f.max) }));
  else if (f.min) parts.push(fill(kept("admin.ops.set.form.min", "min"), { min: code(f.min) }));
  else if (f.max) parts.push(fill(kept("admin.ops.set.form.max", "max"), { max: code(f.max) }));
  if (f.unit) {
    // A unit the console has no word for yet shows in English.
    const k = `admin.ops.set.form.unit.${f.unit.replace(/ /g, "_")}`;
    const w = t(k);
    parts.push(w === k ? f.unit : w);
  }
  if (f.needs) parts.push(t("admin.ops.set.form.needs", { name: settingTitle(f.needs) }));
  if (f.docs && docs)
    parts.push(
      <a href={`https://github.com/Imposter/gatehouse/blob/main/docs/${f.docs}`} target="_blank" rel="noreferrer" className="text-primary hover:underline">
        {t("admin.ops.set.form.docs")}
      </a>,
    );
  if (!parts.length) return null;
  return (
    <p className="m-0 text-xs text-muted-foreground">
      {parts.map((p, i) => (
        <span key={i}>
          {i > 0 && " · "}
          {p}
        </span>
      ))}
    </p>
  );
}

/** The control for one field, by its shape; a value of another shape shows as YAML. */
function FieldControl({ field: f, node, path, cat, label, fallback, sibling }: { field: SchemaField; node: YNode | undefined; path: Path; cat: string; label: string; fallback: string; sibling?: YNode }) {
  const { t } = useUI();
  const { eff, set } = useContext(Ctx);
  const control = controlOf(f);
  if (f.secret && (control === "scalar" || !node || node.t === "scalar")) return <SecretControl field={f} node={node} path={path} label={label} sibling={sibling} />;
  if (!fits(f, node)) return <InlineYaml label={label} hideLabel node={node} onChange={(v) => set(path, v)} />;
  switch (control) {
    case "scalar":
      return <ScalarControl field={f} cat={cat} label={label} value={textOf(node)} set={!isUnset(node)} fallback={fallback} onChange={(v) => set(path, v === "" ? undefined : scalarFor(f.kind, v))} />;
    case "scalars": {
      const item = f.item!;
      const shownNode = isUnset(node) ? startValue(f, getAt(eff, path)) : node;
      const values = textsOf(shownNode);
      const onChange = (vs: string[]) => set(path, { t: "list", items: vs.map((v) => scalarFor(item.kind, v)) });
      const bad = values.map((v) => (validValue(item.kind, v) ? undefined : badText(t, item.kind)));
      const opts = item.options ?? [];
      return opts.length || item.enum?.length ? (
        <ChipsField label={label} hideLabel values={values} onChange={onChange} suggestions={opts.length ? opts.map((o) => o.value) : item.enum!} error={bad.find(Boolean)} />
      ) : (
        <ListField label={label} hideLabel values={values} onChange={onChange} addLabel={t("admin.ops.set.form.add_value")} errors={bad} mono placeholder={f.example} />
      );
    }
    case "object":
      return <ObjectFields field={f} node={node} path={path} cat={cat} />;
    case "items":
      return <ItemCards field={f} node={node} path={path} cat={cat} label={label} />;
  }
  return <InlineYaml label={label} hideLabel node={node} onChange={(v) => set(path, v)} />;
}

function badText(t: (k: string) => string, kind: string): string {
  return t(kind === "int" ? "admin.ops.set.form.bad_int" : kind === "float" ? "admin.ops.set.form.bad_float" : kind === "duration" ? "admin.ops.set.form.bad_duration" : "admin.ops.set.form.bad_bool");
}

/** A value: option cards (or a choice, for many options), or text checked as a number or a duration; a left-out value shows what applies as its placeholder. */
function ScalarControl({ field: f, cat, label, value, set: isSet, fallback, onChange }: { field: SchemaField; cat: string; label: string; value: string; set: boolean; fallback: string; onChange: (v: string) => void }) {
  const { t } = useUI();
  const words = useFieldWords();
  const opts: FieldOption[] = f.options?.length ? f.options : (f.enum ?? []).map((v) => ({ value: v, label: v }));
  const current = isSet ? value : fallback;
  if (opts.length && (current === "" || opts.some((o) => o.value === current))) {
    const shown = opts.map((o) => {
      const w = words.option(cat, o);
      return { value: o.value, label: w.label, description: w.help, code: o.value === f.default ? t("admin.ops.set.form.option_default", { value: o.value }) : o.value };
    });
    if (opts.length <= 6) {
      return (
        <div className="[&_legend]:sr-only">
          <RadioCards<string> legend={label} value={current} onChange={onChange} options={shown} />
        </div>
      );
    }
    return <Select<string> label={label} hideLabel value={current} onChange={onChange} options={[...(current === "" ? [{ value: "", label: t("admin.ops.set.form.choose") }] : []), ...shown]} />;
  }
  return (
    <Field
      label={label}
      hideLabel
      value={value}
      onChange={onChange}
      mono
      placeholder={isSet ? undefined : fallback || f.example}
      type={f.kind === "int" || f.kind === "float" ? "text" : undefined}
      error={validValue(f.kind, value) ? undefined : badText(t, f.kind)}
    />
  );
}

type SecretMode = "value" | "env" | "file";

const envRef = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/;

/**
 * A secret, in one of its three forms: the value in the file (never shown; set it with the
 * CLI), a ${NAME} the server reads from its environment, or a file on the server (the
 * field's _file sibling). Writing one form takes the others out.
 */
function SecretControl({ field: f, node, path, label, sibling }: { field: SchemaField; node: YNode | undefined; path: Path; label: string; sibling?: YNode }) {
  const { t } = useUI();
  const { set } = useContext(Ctx);
  const fileKey = f.file;
  const filePath = fileKey ? [...path.slice(0, -1), fileKey] : undefined;
  const fileNode = fileKey ? getAt(sibling, [fileKey]) : undefined;
  const value = textOf(node);
  const env = envRef.exec(value)?.[1];
  const found: SecretMode = !isUnset(fileNode) ? "file" : env !== undefined ? "env" : "value";
  const [mode, setMode] = useState<SecretMode>(found);
  const [envName, setEnvName] = useState(env ?? "");
  const modes: { value: SecretMode; label: string }[] = [
    { value: "value", label: t("admin.ops.set.form.secret.value") },
    { value: "env", label: t("admin.ops.set.form.secret.env") },
    ...(filePath ? [{ value: "file" as const, label: t("admin.ops.set.form.secret.file") }] : []),
  ];
  return (
    <div className="flex flex-col gap-2">
      <FilterChips<SecretMode> label={t("admin.ops.set.form.secret.form_of", { name: label })} value={mode} onChange={setMode} options={modes} />
      {mode === "value" && (
        <Field
          label={label}
          hideLabel
          value={found === "value" && !isUnset(node) ? redacted : ""}
          onChange={() => {}}
          readOnly
          mono
          placeholder={t("admin.ops.set.form.secret.not_set")}
          hint={withCommand(t("admin.ops.set.form.secret_hint"), "gatehouse config set-secret")}
        />
      )}
      {mode === "env" && (
        <Field
          label={t("admin.ops.set.form.secret.env_label", { name: label })}
          value={envName}
          mono
          placeholder="SMTP_PASSWORD"
          error={envName && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(envName) ? t("admin.ops.set.form.secret.env_bad") : undefined}
          hint={withCommand(t("admin.ops.set.form.secret.env_hint", { ref: `\${${envName || "NAME"}}` }), `\${${envName || "NAME"}}`)}
          onChange={(v) => {
            setEnvName(v);
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(v)) return;
            set(path, { t: "scalar", raw: `"\${${v}}"` });
            if (filePath && !isUnset(fileNode)) set(filePath, undefined);
          }}
        />
      )}
      {mode === "file" && filePath && (
        <Field
          label={t("admin.ops.set.form.secret.file_label", { name: label })}
          value={textOf(fileNode)}
          mono
          placeholder="/run/secrets/…"
          hint={t("admin.ops.set.form.secret.file_hint")}
          onChange={(v) => {
            set(filePath, v === "" ? undefined : scalarFor("string", v));
            if (!isUnset(node)) set(path, undefined);
          }}
        />
      )}
    </div>
  );
}

/**
 * A list of objects as cards, one per item, each opened to edit its fields; Add starts an
 * item from one of the list's presets or kinds (a field of the item with options, such as
 * an upstream's preset or type), or empty.
 */
function ItemCards({ field: f, node, path, cat, label }: { field: SchemaField; node: YNode | undefined; path: Path; cat: string; label: string }) {
  const { t } = useUI();
  const words = useFieldWords();
  const { set, root, problems } = useContext(Ctx);
  const items = node?.t === "list" ? node.items : [];
  const [open, setOpen] = useState<number | null>(null);
  const itemCat = `${cat}.[]`;
  const itemField = f.item!;
  const starters = ["preset", "type", "provider", "kind"]
    .map((n) => itemField.fields?.find((x) => x.name === n && x.options?.length))
    .filter((x): x is SchemaField => !!x);
  const idField = itemField.fields?.find((x) => ["id", "name", "client_id"].includes(x.name ?? ""));
  const add = (start: [string, string][]) => {
    const entries: [string, YNode][] = start.map(([k, v]) => [k, scalarFor("string", v)]);
    set(path, { t: "list", items: [...items, { t: "map", entries }] });
    setOpen(items.length);
  };
  const kindOf = (item: YNode) => {
    for (const s of starters) {
      const v = textOf(getAt(item, [s.name!])) || s.default || "";
      const o = s.options!.find((x) => x.value === v);
      if (o) return words.option(`${itemCat}.${s.name}`, o).label;
    }
    return "";
  };
  const hasProblem = (i: number) => [...problems.keys()].some((k) => k.startsWith(problemKey([root, ...path, i])));
  return (
    <div className="flex flex-col gap-2">
      {items.length === 0 && <p className="m-0 text-[0.8125rem] text-muted-foreground">{t("admin.ops.set.form.list.empty")}</p>}
      {items.map((item, i) => {
        const name = itemLabel(item, i);
        const kind = kindOf(item);
        const isOpen = open === i;
        return (
          <div key={i} className={cn("flex flex-col rounded-md border bg-card", hasProblem(i) ? "border-destructive" : "border-border-strong")}>
            <div className="flex items-center gap-3 px-3 py-2">
              <span aria-hidden="true" className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted font-semibold uppercase">
                {name.replace(/^#/, "").slice(0, 1)}
              </span>
              <span className="flex min-w-0 flex-1 flex-col">
                <span className="truncate font-semibold" dir="auto">
                  {name}
                </span>
                {kind && <span className="truncate text-xs text-muted-foreground">{kind}</span>}
              </span>
              {hasProblem(i) && <Icon name="alert" size={16} className="text-destructive" />}
              <Button small variant="ghost" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : i)}>
                {t(isOpen ? "admin.ops.set.form.list.done" : "admin.ops.set.form.list.edit")}
              </Button>
              <IconButton small icon="close" label={t("admin.remove_named", { name })} onClick={() => (setOpen(null), set([...path, i], undefined))} />
            </div>
            {isOpen && (
              <div className="border-t border-border-subtle px-3 py-3">
                {item.t === "map" ? <ObjectFields field={itemField} node={item} path={[...path, i]} cat={itemCat} /> : <InlineYaml label={name} node={item} onChange={(v) => set([...path, i], v)} />}
              </div>
            )}
          </div>
        );
      })}
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={t("admin.ops.set.form.list.add_to", { name: label })}>
        <span className="text-xs text-muted-foreground">{t("admin.ops.set.form.list.add")}</span>
        {starters.slice(0, 1).flatMap((s) =>
          s.options!.map((o) => (
            <Button key={`${s.name}-${o.value}`} small onClick={() => add([...(idField?.name === "id" ? ([["id", o.value]] as [string, string][]) : []), [s.name!, o.value]])}>
              {words.option(`${itemCat}.${s.name}`, o).label}
            </Button>
          )),
        )}
        {starters.slice(1, 2).flatMap((s) =>
          s.options!.map((o) => (
            <Button key={`${s.name}-${o.value}`} small onClick={() => add([[s.name!, o.value]])}>
              {words.option(`${itemCat}.${s.name}`, o).label}
            </Button>
          )),
        )}
        <Button small icon="plus" onClick={() => add([])}>
          {t(starters.length ? "admin.ops.set.form.list.add_other" : "admin.ops.set.form.list.add_one")}
        </Button>
      </div>
    </div>
  );
}

/** A field written as YAML in the form (a mapping, a value of no fixed shape): read on each change, kept as typed. */
function InlineYaml({ label, node, onChange, hint, hideLabel }: { label: string; node: YNode | undefined; onChange: (v: YNode) => void; hint?: string; hideLabel?: boolean }) {
  const { t } = useUI();
  const [draft, setDraft] = useState<string>();
  const [err, setErr] = useState<string>();
  const id = useId();
  const report = useContext(BrokenContext);
  useEffect(() => {
    report(id, !!err);
    return () => report(id, false);
  }, [err, id, report]);
  const text = draft ?? (node && !isUnset(node) ? writeYamlTree(node) : "");
  return (
    <Field
      label={label}
      hideLabel={hideLabel}
      value={text}
      rows={Math.min(16, Math.max(3, text.split("\n").length + 1))}
      mono
      hint={hint ?? t("admin.ops.set.form.yaml_hint")}
      error={err ? t("admin.ops.set.form.yaml_invalid", { reason: err }) : undefined}
      onChange={(v) => {
        setDraft(v);
        const r = readTree(v);
        setErr(r.error);
        if (r.tree) onChange(r.tree);
      }}
    />
  );
}
