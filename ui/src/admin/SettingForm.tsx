import { createContext, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { ChipsField, Field, IconButton, Icon, ListField, Select, Toggle } from "./components";
import { redacted } from "./opsMath";
import {
  controlOf,
  fits,
  getAt,
  keysOf,
  parseYamlTree,
  scalarFor,
  setAt,
  startValue,
  textOf,
  textsOf,
  validValue,
  writeYamlTree,
  type Path,
  type SchemaField,
  type YNode,
} from "./settingsForm";

// A setting's form, made from its shape (GET /settings/schema), over the YAML text of the
// editor: the form reads the text, and each change writes the text again. Only the fields
// set in the text are shown; "Add field" adds one, starting from what the realm uses now.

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

/** Tells the form which of its inline YAML fields don't read now (by an ID of each). */
const BrokenContext = createContext<(id: string, broken: boolean) => void>(() => {});

/**
 * The form of a setting. onBroken gets how many of its inline YAML fields don't read: while
 * one doesn't, the text holds that field's last value that did, and the editor waits.
 */
export function SettingForm(props: { name: string; schema: SchemaField; text: string; onText: (s: string) => void; effective: string; onBroken?: (n: number) => void }) {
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

function FormBody({ name, schema, text, onText, effective }: { name: string; schema: SchemaField; text: string; onText: (s: string) => void; effective: string }) {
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
  const eff = readTree(effective).tree;
  const set: Set = (path, v) => onText(writeYamlTree(setAt(tree, path, v)));
  const control = controlOf(schema);
  if (control === "object") {
    return <ObjectFields root={name} field={schema} node={tree} path={[]} eff={eff} set={set} top />;
  }
  return <FieldControl root={name} field={{ ...schema, name }} node={tree} path={[]} set={set} />;
}

/** An object's fields that are set, each with Remove, and Add field for the rest. */
function ObjectFields({ root, field, node, path, eff, set, top }: { root: string; field: SchemaField; node: YNode; path: Path; eff?: YNode; set: Set; top?: boolean }) {
  const { t } = useUI();
  const known = field.fields ?? [];
  const present = keysOf(node);
  const addable = known.filter((f) => f.name && !f.secret && !present.includes(f.name));
  return (
    <div className="flex flex-col gap-3">
      {present.length === 0 && top && <p className="m-0 text-[0.8125rem] text-muted-foreground">{t("admin.ops.set.form.empty")}</p>}
      {present.map((k) => {
        const f = known.find((x) => x.name === k);
        const at = [...path, k];
        const v = getAt(node, [k]);
        const wide = !!f && controlOf(f) === "object" && fits(f, v);
        const toggle = f?.kind === "bool" && !f.secret && ["true", "false", ""].includes(textOf(v)) && fits(f, v);
        return (
          <FieldRow key={k} name={k} onRemove={() => set(at, undefined)} layout={wide ? "box" : toggle ? "inline" : "labelled"}>
            {f ? (
              <FieldControl root={root} field={f} node={v} path={at} eff={eff} set={set} />
            ) : (
              <InlineYaml label={k} node={v} onChange={(n) => set(at, n)} hint={t("admin.ops.set.form.unknown")} />
            )}
          </FieldRow>
        );
      })}
      {addable.length > 0 && (
        <div className="max-w-xs">
          <Select<string>
            label={t("admin.ops.set.form.add_field_to", { name: [root, ...path].join(".") })}
            hideLabel
            value=""
            onChange={(k) => {
              const f = addable.find((x) => x.name === k);
              if (f) set([...path, k], startValue(f, getAt(eff, [...path, k])));
            }}
            options={[{ value: "", label: t("admin.ops.set.form.add_field") }, ...addable.map((f) => ({ value: f.name!, label: f.name! }))]}
          />
        </div>
      )}
    </div>
  );
}

/**
 * A field with its Remove button beside it: level with the input under a label, with a
 * switch's row, or (an object's) in the heading of its box.
 */
function FieldRow({ name, onRemove, layout, children }: { name: string; onRemove: () => void; layout: "box" | "inline" | "labelled"; children: ReactNode }) {
  const { t } = useUI();
  const remove = <IconButton small icon="close" label={t("admin.remove_named", { name })} onClick={onRemove} />;
  if (layout === "box") {
    return (
      <fieldset className="m-0 flex min-w-0 flex-col gap-3 rounded-lg border border-border-subtle px-3.5 pt-1 pb-3">
        <legend className="flex items-center gap-1 px-1 font-mono text-sm font-semibold">
          {name}
          {remove}
        </legend>
        {children}
      </fieldset>
    );
  }
  return (
    <div className={layout === "inline" ? "flex items-center gap-2" : "flex items-start gap-2"}>
      <div className="min-w-0 flex-1">{children}</div>
      <div className={layout === "inline" ? "" : "pt-7"}>{remove}</div>
    </div>
  );
}

/** The control for one field, by its shape; a value of another shape shows as YAML. */
function FieldControl({ root, field: f, node, path, eff, set }: { root: string; field: SchemaField; node: YNode | undefined; path: Path; eff?: YNode; set: Set }) {
  const { t } = useUI();
  const name = f.name ?? "";
  const control = controlOf(f);
  if (f.secret && (control === "scalar" || !node || node.t === "scalar")) {
    return <Field label={name} value={textOf(node)} onChange={() => {}} readOnly mono placeholder={redacted} hint={withCommand(t("admin.ops.set.form.secret_hint"), "gatehouse config set-secret")} />;
  }
  if (!fits(f, node)) return <InlineYaml label={name} node={node} onChange={(v) => set(path, v)} />;
  switch (control) {
    case "scalar":
      return <ScalarControl field={f} label={name} value={textOf(node)} onChange={(v) => set(path, scalarFor(f.kind, v))} />;
    case "scalars": {
      const item = f.item!;
      const values = textsOf(node);
      const onChange = (vs: string[]) => set(path, { t: "list", items: vs.map((v) => scalarFor(item.kind, v)) });
      const bad = values.map((v) => (validValue(item.kind, v) ? undefined : badText(t, item.kind)));
      return item.enum?.length ? (
        <ChipsField label={name} values={values} onChange={onChange} suggestions={item.enum} error={bad.find(Boolean)} />
      ) : (
        <ListField label={name} values={values} onChange={onChange} addLabel={t("admin.ops.set.form.add_value")} errors={bad} mono />
      );
    }
    case "object":
      return <ObjectFields root={root} field={f} node={node ?? { t: "map", entries: [] }} path={path} eff={eff} set={set} />;
  }
  return <InlineYaml label={name} node={node} onChange={(v) => set(path, v)} />;
}

function badText(t: (k: string) => string, kind: string): string {
  return t(kind === "int" ? "admin.ops.set.form.bad_int" : kind === "float" ? "admin.ops.set.form.bad_float" : kind === "duration" ? "admin.ops.set.form.bad_duration" : "admin.ops.set.form.bad_bool");
}

/** A value: a switch, a choice of the code's values, or text (checked as a number or a duration). */
function ScalarControl({ field: f, label, value, onChange }: { field: SchemaField; label: string; value: string; onChange: (v: string) => void }) {
  const { t } = useUI();
  if (f.kind === "bool" && (value === "true" || value === "false" || value === "")) {
    return <Toggle label={label} checked={value === "true"} onChange={(v) => onChange(v ? "true" : "false")} />;
  }
  if (f.enum?.length && (value === "" || f.enum.includes(value))) {
    return (
      <Select<string>
        label={label}
        value={value}
        onChange={onChange}
        options={[...(value === "" ? [{ value: "", label: t("admin.ops.set.form.choose") }] : []), ...f.enum.map((v) => ({ value: v, label: v }))]}
      />
    );
  }
  return <Field label={label} value={value} onChange={onChange} mono error={validValue(f.kind, value) ? undefined : badText(t, f.kind)} />;
}

/** A field written as YAML in the form (a list of objects, a mapping): read on each change, kept as typed. */
function InlineYaml({ label, node, onChange, hint }: { label: string; node: YNode | undefined; onChange: (v: YNode) => void; hint?: string }) {
  const { t } = useUI();
  const [draft, setDraft] = useState<string>();
  const [err, setErr] = useState<string>();
  const id = useId();
  const report = useContext(BrokenContext);
  useEffect(() => {
    report(id, !!err);
    return () => report(id, false);
  }, [err, id, report]);
  const text = draft ?? (node ? writeYamlTree(node) : "");
  return (
    <Field
        label={label}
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
