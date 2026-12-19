// The settings forms' pure parts: the shape of each setting (GET /settings/schema), the
// YAML under a key read into a tree and written back, and the changes a form makes to it.
// No imports, so the tests run this as it is.
//
// The YAML is the subset the server writes (block mappings and lists, plain and quoted
// scalars, [flow] and {flow} collections of scalars, "|" text); anything else (anchors,
// tags, multi-line scalars) is refused, and the editor offers the YAML itself. A value the
// form doesn't change is written as it was read, so the server (which merges by value) sees
// no change there.

// ---- the schema ---------------------------------------------------------------------------

export type FieldKind = "string" | "int" | "float" | "bool" | "duration" | "list" | "map" | "object" | "any";

/** One field of the config file, from the Go types. */
export interface SchemaField {
  /** The yaml key (none for a list's item or a mapping's value). */
  name?: string;
  kind: FieldKind;
  fields?: SchemaField[];
  item?: SchemaField;
  value?: SchemaField;
  /** The values the code accepts, when it has a fixed set. */
  enum?: string[];
  secret?: boolean;
  restart?: boolean;
  /** What a list left out of the file means, where that isn't an empty list (signing.algorithms: all of them). */
  unset?: string[];
  /** The values it takes, with their English words (the page's are in the words catalog). */
  options?: FieldOption[];
  // The field's words and facts, from the catalogue (Go doc comments and tags), in English.
  label?: string;
  help?: string;
  /** What applies when it's left out, written as in the file. */
  default?: string;
  min?: string;
  max?: string;
  unit?: string;
  example?: string;
  /** The top-level setting it needs set up. */
  needs?: string;
  /** A secret's sibling field that names a file holding it. */
  file?: string;
  /** Most setups leave it alone: the form folds it away. */
  advanced?: boolean;
  /** Where it's documented: a file in docs/ and an anchor. */
  docs?: string;
}

/** One value a field takes, and its words. */
export interface FieldOption {
  value: string;
  label: string;
  help?: string;
}

/** A field's key in the catalogue: its parent's key and its name ("[]" for a list's item, "*" for a mapping's value). */
export const catalogKey = (parent: string, name: string) => (parent ? `${parent}.${name}` : name);

/** A problem's path (from the top of the file) as one key, to find a field's problems. */
export const problemKey = (path: (string | number)[]) => path.map(String).join("\u0000");

export interface SettingsSchema {
  settings: SchemaField[];
}

const scalarKinds: FieldKind[] = ["string", "int", "float", "bool", "duration"];
export const isScalarKind = (k: FieldKind) => scalarKinds.includes(k);

/** The controls a field gets: a scalar's input, a list of scalars, a nested object, a list of objects (as cards), or YAML. */
export type FieldControl = "scalar" | "scalars" | "object" | "items" | "yaml";

export function controlOf(f: SchemaField): FieldControl {
  if (isScalarKind(f.kind)) return "scalar";
  if (f.kind === "list" && f.item && isScalarKind(f.item.kind)) return "scalars";
  if (f.kind === "list" && f.item?.kind === "object") return "items";
  if (f.kind === "object") return "object";
  return "yaml";
}

/** Whether a setting can be shown as a form at all: an object, a value, or a list of values. */
export const hasForm = (f: SchemaField) => controlOf(f) !== "yaml";

/**
 * Whether the form shows all of a setting without falling back to YAML: a value, a list of
 * values, a list of objects, or an object, whose fields are all of known shape (mappings are
 * YAML inside the form, which is fine; a field of no fixed shape isn't).
 */
export function formFirst(f: SchemaField): boolean {
  const known = (x: SchemaField): boolean =>
    x.kind !== "any" && (x.kind !== "object" || (x.fields ?? []).every(known)) && (controlOf(x) !== "items" || known(x.item!));
  return hasForm(f) && known(f);
}

// ---- the YAML tree ------------------------------------------------------------------------

/** A scalar as written (plain, "double" or 'single' quoted; "" for null), a list, or a mapping. */
export type YNode = { t: "scalar"; raw: string } | { t: "list"; items: YNode[] } | { t: "map"; entries: [string, YNode][] };

export class YamlFormError extends Error {}

const fail = (line: number, what: string): never => {
  throw new YamlFormError(`line ${line + 1}: ${what}`);
};

/** The line without a trailing comment (a " #" outside quotes). */
function stripComment(s: string): string {
  let q = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === "\\" && q === '"') i++;
      else if (c === q) q = "";
    } else if (c === '"' || c === "'") {
      if (i === 0 || /[\s:[{,-]/.test(s[i - 1])) q = c;
    } else if (c === "#" && (i === 0 || /\s/.test(s[i - 1]))) {
      return s.slice(0, i).trimEnd();
    }
  }
  return s.trimEnd();
}

/** A flow collection on one line ("[a, {b: c}]"), read whole. */
function parseFlow(s: string, line: number): YNode {
  let i = 0;
  const space = () => {
    while (i < s.length && s[i] === " ") i++;
  };
  const scalar = (inMap: boolean): string => {
    space();
    const from = i;
    if (s[i] === '"' || s[i] === "'") {
      const q = s[i++];
      // To the closing quote: past \x in "double", '' in 'single'.
      for (; i < s.length; i++) {
        if (q === '"' && s[i] === "\\") i++;
        else if (q === "'" && s[i] === "'" && s[i + 1] === "'") i++;
        else if (s[i] === q) break;
      }
      if (i >= s.length) fail(line, "an unclosed quote");
      i++;
    } else {
      while (i < s.length && !",[]{}".includes(s[i]) && !(inMap && s[i] === ":" && (s[i + 1] === " " || s[i + 1] === undefined || ",}".includes(s[i + 1])))) i++;
    }
    return scalarRaw(s.slice(from, i).trim(), line);
  };
  const value = (): YNode => {
    space();
    if (s[i] === "[") {
      i++;
      const items: YNode[] = [];
      space();
      while (s[i] !== "]") {
        items.push(value());
        space();
        if (s[i] === ",") i++;
        else if (s[i] !== "]") fail(line, "a flow list that isn't closed");
        space();
      }
      i++;
      return { t: "list", items };
    }
    if (s[i] === "{") {
      i++;
      const entries: [string, YNode][] = [];
      space();
      while (s[i] !== "}") {
        const k = scalar(true);
        space();
        if (s[i] !== ":") fail(line, `"${k}" isn't key: value`);
        i++;
        space();
        const v: YNode = s[i] === "," || s[i] === "}" ? { t: "scalar", raw: "" } : value();
        entries.push([scalarValue(k), v]);
        space();
        if (s[i] === ",") i++;
        else if (s[i] !== "}") fail(line, "a flow mapping that isn't closed");
        space();
      }
      i++;
      return { t: "map", entries };
    }
    if (i >= s.length) fail(line, "a flow collection over several lines");
    return { t: "scalar", raw: scalar(false) };
  };
  const out = value();
  space();
  if (i < s.length) fail(line, "more after a flow collection");
  return out;
}

/** A single-line scalar as written, checked: one that is whole, and no anchor, alias or tag. */
function scalarRaw(s: string, line: number): string {
  if (s === "") return "";
  if (/^[&*!]/.test(s)) fail(line, "anchors, aliases and tags");
  if (s.startsWith('"')) {
    if (!/^"(?:[^"\\]|\\.)*"$/.test(s)) fail(line, "a quoted value over several lines");
  } else if (s.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(s)) fail(line, "a quoted value over several lines");
  } else if (/^[|>]/.test(s)) {
    fail(line, "this block text style");
  } else if (s === "-" || s.startsWith("- ")) {
    fail(line, "a list inside a list item");
  }
  return s;
}

/** The text a scalar stands for ("" for null). */
export function scalarValue(raw: string): string {
  if (raw.startsWith('"')) {
    try {
      return JSON.parse(raw) as string;
    } catch {
      return raw.slice(1, -1);
    }
  }
  if (raw.startsWith("'")) return raw.slice(1, -1).replace(/''/g, "'");
  if (raw === "~" || raw === "null" || raw === "Null" || raw === "NULL") return "";
  return raw;
}

/** Whether a scalar is null (an empty value, ~ or null). */
export const isNull = (raw: string) => raw === "" || raw === "~" || /^(null|Null|NULL)$/.test(raw);

const plainKey = /^[A-Za-z0-9_][A-Za-z0-9_./-]*$/;
const keyRe = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#&*!|>%@`[\]{},?-][^:#]*?|-[^\s:][^:#]*?)\s*:(?:\s+(.*))?$/;

/**
 * Reads the YAML under a key into a tree. Throws a YamlFormError for what the form doesn't
 * read (the editor then offers the YAML itself). Empty text is null.
 */
export function parseYamlTree(doc: string): YNode {
  const lines = doc.replace(/\r\n/g, "\n").split("\n");
  type Line = { n: number; indent: number; text: string };
  const at = (i: number): Line | undefined => {
    for (; i < lines.length; i++) {
      const raw = lines[i];
      if (raw.includes("\t") && /^\s*\t/.test(raw)) fail(i, "tabs for indentation");
      const text = stripComment(raw.trim());
      if (text === "") continue;
      if (text === "---" || text === "...") fail(i, "document markers");
      return { n: i, indent: raw.length - raw.trimStart().length, text };
    }
    return undefined;
  };
  let pos = 0; // the next raw line to read
  const peek = () => at(pos);
  const take = () => {
    const l = at(pos)!;
    pos = l.n + 1;
    return l;
  };

  // "|" text: the raw lines below, more indented than the key's line.
  const blockText = (style: string, parent: number, line: number): YNode => {
    if (style !== "|" && style !== "|-") fail(line, "this block text style");
    const body: string[] = [];
    let indent = -1;
    while (pos < lines.length) {
      const raw = lines[pos];
      const ind = raw.length - raw.trimStart().length;
      if (raw.trim() !== "" && ind <= parent) break;
      if (raw.trim() !== "" && indent < 0) indent = ind;
      body.push(raw);
      pos++;
    }
    while (body.length && body[body.length - 1].trim() === "") body.pop();
    const text = body.map((l) => l.slice(Math.max(0, indent))).join("\n");
    return { t: "scalar", raw: quote(style === "|" ? text + "\n" : text) };
  };

  // The value after "key:" (or "- ") on a line at indent.
  const valueOf = (rest: string, indent: number, line: number): YNode => {
    if (rest === "") {
      const next = peek();
      if (next && (next.indent > indent || (next.indent === indent && (next.text === "-" || next.text.startsWith("- "))))) return node(next.indent);
      return { t: "scalar", raw: "" };
    }
    if (/^[|>]/.test(rest)) return blockText(rest, indent, line);
    const out: YNode = rest.startsWith("[") || rest.startsWith("{") ? parseFlow(rest, line) : { t: "scalar", raw: scalarRaw(rest, line) };
    // More-indented lines after a value: a value over several lines.
    const next = peek();
    if (next && next.indent > indent) fail(next.n, "a value over several lines");
    return out;
  };

  // A mapping's entry "key: rest", at indent, into entries.
  const entry = (entries: [string, YNode][], text: string, indent: number, line: number) => {
    const k = keyRe.exec(text);
    if (!k) return fail(line, `"${text}" isn't key: value`);
    const key = scalarValue(k[1]);
    if (key === "<<") fail(line, "merge keys");
    if (entries.some(([x]) => x === key)) fail(line, `${key} twice`);
    entries.push([key, valueOf((k[2] ?? "").trim(), indent, line)]);
  };

  const node = (indent: number): YNode => {
    const first = peek()!;
    if (first.text === "-" || first.text.startsWith("- ")) {
      const items: YNode[] = [];
      for (let l = peek(); l && l.indent === indent && (l.text === "-" || l.text.startsWith("- ")); l = peek()) {
        take();
        const rest = l.text.slice(1).trimStart();
        const itemIndent = indent + (l.text.length - rest.length);
        if (keyRe.test(rest)) {
          // A mapping item: "- key: value", then its other keys at the item's indent.
          const entries: [string, YNode][] = [];
          entry(entries, rest, itemIndent, l.n);
          for (let m = peek(); m && m.indent === itemIndent && !(m.text === "-" || m.text.startsWith("- ")); m = peek()) {
            take();
            entry(entries, m.text, itemIndent, m.n);
          }
          items.push({ t: "map", entries });
        } else {
          items.push(valueOf(rest, indent, l.n));
        }
      }
      const after = peek();
      if (after && after.indent > indent) fail(after.n, "unexpected indentation");
      return { t: "list", items };
    }
    const entries: [string, YNode][] = [];
    for (let l = peek(); l && l.indent === indent && !(l.text === "-" || l.text.startsWith("- ")); l = peek()) {
      take();
      entry(entries, l.text, indent, l.n);
    }
    const after = peek();
    if (after && after.indent > indent) fail(after.n, "unexpected indentation");
    return { t: "map", entries };
  };

  const first = peek();
  if (!first) return { t: "scalar", raw: "" };
  let out: YNode;
  if (first.text === "-" || first.text.startsWith("- ") || keyRe.test(first.text)) {
    out = node(first.indent);
  } else {
    take();
    out = valueOf(first.text, first.indent - 1, first.n);
  }
  const rest = peek();
  if (rest) fail(rest.n, "more after the value");
  return out;
}

// ---- writing it back ----------------------------------------------------------------------

/** A string in double quotes (JSON's escapes are YAML's). */
export const quote = (s: string) => JSON.stringify(s);

const special = /^(true|false|yes|no|on|off|y|n|null|~|[-+]?(\.inf|\.nan)|[-+]?(0x[0-9a-f]+|0o?[0-7]+|[0-9][0-9_]*(\.[0-9_]*)?(e[-+]?[0-9]+)?|\.[0-9]+(e[-+]?[0-9]+)?))$/i;

/** Whether a string can be written plain and read back as the same string. */
export function plainSafe(s: string): boolean {
  if (s === "" || s !== s.trim() || /[\n\r\t]/.test(s)) return false;
  if (/^[-?:,[\]{}#&*!|>'"%@`]/.test(s) && !/^-[^\s-]/.test(s)) return false;
  if (/^-/.test(s) && special.test(s)) return false;
  if (s.includes(": ") || s.includes(" #") || s.endsWith(":")) return false;
  if (special.test(s)) return false;
  return true;
}

/** A form's value as a scalar of a field's kind: a number or true/false as is, text plain when it can be. */
export function scalarFor(kind: FieldKind, v: string): YNode {
  const s = v.trim();
  if (kind === "bool" && (s === "true" || s === "false")) return { t: "scalar", raw: s };
  if ((kind === "int" || kind === "float") && s !== "" && special.test(s) && !/^(true|false|yes|no|on|off|y|n|null|~)$/i.test(s)) return { t: "scalar", raw: s };
  if ((kind === "int" || kind === "float" || kind === "bool") && s === "") return { t: "scalar", raw: "" };
  return { t: "scalar", raw: plainSafe(v) ? v : quote(v) };
}

const keyText = (k: string) => (plainKey.test(k) && !special.test(k) ? k : quote(k));

/**
 * The tree as YAML, two-space indented, block style (empty collections as [] and {}). Null,
 * and a mapping with nothing in it, are "" (the setting isn't in the file: the same).
 */
export function writeYamlTree(n: YNode): string {
  const out: string[] = [];
  const empty = (x: YNode) => (x.t === "list" && x.items.length === 0 ? "[]" : x.t === "map" && x.entries.length === 0 ? "{}" : undefined);
  const mapping = (entries: [string, YNode][], pad: string) => {
    for (const [k, v] of entries) {
      const e = empty(v);
      if (v.t === "scalar") out.push(`${pad}${keyText(k)}:${v.raw === "" ? "" : " " + v.raw}`);
      else if (e) out.push(`${pad}${keyText(k)}: ${e}`);
      else {
        out.push(`${pad}${keyText(k)}:`);
        block(v, pad + "  ");
      }
    }
  };
  const block = (x: YNode, pad: string) => {
    if (x.t === "map") return mapping(x.entries, pad);
    if (x.t === "scalar") return out.push(pad + x.raw);
    for (const item of x.items) {
      const e = empty(item);
      if (item.t === "scalar") out.push(`${pad}-${item.raw === "" ? "" : " " + item.raw}`);
      else if (e) out.push(`${pad}- ${e}`);
      else if (item.t === "map") {
        const at = out.length;
        mapping(item.entries, pad + "  ");
        out[at] = `${pad}- ${out[at].slice(pad.length + 2)}`;
      } else {
        out.push(`${pad}-`);
        block(item, pad + "  ");
      }
    }
  };
  if (n.t === "scalar") return n.raw === "" ? "" : n.raw + "\n";
  if (n.t === "map" && n.entries.length === 0) return "";
  const e = empty(n);
  if (e) return e + "\n";
  block(n, "");
  return out.join("\n") + "\n";
}

// ---- changing it --------------------------------------------------------------------------

export type Path = (string | number)[];

const nullNode: YNode = { t: "scalar", raw: "" };

/** The node at path, or undefined. */
export function getAt(n: YNode | undefined, path: Path): YNode | undefined {
  let cur = n;
  for (const step of path) {
    if (!cur) return undefined;
    if (typeof step === "number") cur = cur.t === "list" ? cur.items[step] : undefined;
    else cur = cur.t === "map" ? cur.entries.find(([k]) => k === step)?.[1] : undefined;
  }
  return cur;
}

/**
 * The tree with the node at path set to v (undefined removes it). A key that is there keeps
 * its place; a new one goes last. Missing mappings on the way are made (a null is one).
 */
export function setAt(n: YNode, path: Path, v: YNode | undefined): YNode {
  if (path.length === 0) return v ?? nullNode;
  const [step, ...rest] = path;
  if (typeof step === "number") {
    const items = n.t === "list" ? [...n.items] : [];
    if (rest.length === 0 && v === undefined) items.splice(step, 1);
    else items[step] = setAt(items[step] ?? nullNode, rest, v);
    return { t: "list", items };
  }
  const entries: [string, YNode][] = n.t === "map" ? [...n.entries] : [];
  const i = entries.findIndex(([k]) => k === step);
  if (rest.length === 0 && v === undefined) {
    if (i >= 0) entries.splice(i, 1);
  } else {
    const next = setAt(i >= 0 ? entries[i][1] : nullNode, rest, v);
    if (i >= 0) entries[i] = [step, next];
    else entries.push([step, next]);
  }
  return { t: "map", entries };
}

/** The keys a mapping has, in its order ([] for anything else). */
export const keysOf = (n: YNode | undefined) => (n?.t === "map" ? n.entries.map(([k]) => k) : []);

/** The text of a scalar ("" for anything else). */
export const textOf = (n: YNode | undefined) => (n?.t === "scalar" ? scalarValue(n.raw) : "");

/** The texts of a list of scalars ([] for a null). */
export const textsOf = (n: YNode | undefined) => (n?.t === "list" ? n.items.map(textOf) : []);

/** Whether a node can be shown as a field of this shape (else the field shows its YAML). */
export function fits(f: SchemaField, n: YNode | undefined): boolean {
  if (!n || (n.t === "scalar" && isNull(n.raw))) return true;
  switch (controlOf(f)) {
    case "scalar":
      return n.t === "scalar";
    case "scalars":
      return n.t === "list" && n.items.every((x) => x.t === "scalar");
    case "object":
      return n.t === "map";
    case "items":
      return n.t === "list" && n.items.every((x) => x.t === "map" || (x.t === "scalar" && isNull(x.raw)));
  }
  return true;
}

/** Whether a node is left out: missing, or a null (the same to the server). */
export const isUnset = (n: YNode | undefined) => !n || (n.t === "scalar" && isNull(n.raw));

/**
 * The value a field starts with when it's added: what the realm uses now for a value or a
 * list of values (from the effective settings), else what leaving it out means (the field's
 * unset values, so signing.algorithms doesn't start as an empty list the server refuses), else empty, so adding an object doesn't
 * write every default into the file.
 */
export function startValue(f: SchemaField, effective: YNode | undefined): YNode {
  const c = controlOf(f);
  if (c === "scalar" && effective?.t === "scalar" && !isNull(effective.raw) && scalarValue(effective.raw) !== "[redacted]") return effective;
  if (c === "scalars" && effective?.t === "list" && effective.items.length > 0 && effective.items.every((x) => x.t === "scalar")) return effective;
  if (c === "scalars" && f.unset?.length) return { t: "list", items: f.unset.map((v) => scalarFor(f.item?.kind ?? "string", v)) };
  if (c === "scalars" && effective?.t === "list" && effective.items.every((x) => x.t === "scalar")) return effective;
  if (c === "scalar") return f.kind === "bool" ? { t: "scalar", raw: "false" } : f.kind === "string" || f.kind === "duration" ? { t: "scalar", raw: '""' } : nullNode;
  if (f.kind === "list" || c === "scalars") return { t: "list", items: [] };
  return { t: "map", entries: [] };
}

// ---- checking values ----------------------------------------------------------------------

const durationRe = /^[-+]?((\d+(\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h))+$/;

/** Whether text is a Go duration ("90s", "1h30m", "0"). */
export const isDuration = (s: string) => s === "0" || durationRe.test(s);

/** A Go duration as people write it: 15m0s is 15m, 1h0m0s is 1h, 1m30s stays. */
export function shortDuration(s: string): string {
  if (!isDuration(s) || s === "0") return s;
  // Go writes 0s after minutes or hours, and 0m after hours.
  return s.replace(/([hm])0s$/, "$1").replace(/h0m$/, "h");
}

/** Whether text is a value of a field's kind ("" and ${ENV} references pass: the server checks those). */
export function validValue(kind: FieldKind, s: string): boolean {
  if (s === "" || /\$\{[A-Za-z_][A-Za-z0-9_]*\}/.test(s)) return true;
  switch (kind) {
    case "int":
      return /^[-+]?\d+$/.test(s);
    case "float":
      return /^[-+]?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?$/.test(s);
    case "bool":
      return s === "true" || s === "false";
    case "duration":
      return isDuration(s);
  }
  return true;
}

// ---- a setting at a glance ------------------------------------------------------------------

/** One line of a setting's summary: a field's dotted path (empty for the setting itself) and its value. */
export interface SummaryFact {
  path: string;
  value: string;
}

/** What names a list's item: the first of these fields that it has. */
const nameFields = ["id", "client_id", "name", "url", "entity_id"];

/** What a list's item is called: its id, name or URL, else its number. */
export function itemLabel(n: YNode, i: number): string {
  if (n.t === "scalar") return scalarValue(n.raw);
  if (n.t === "map") for (const f of nameFields) {
    const v = textOf(n.entries.find(([k]) => k === f)?.[1]);
    if (v) return v;
  }
  return `#${i + 1}`;
}

/**
 * A setting's YAML at a glance: its fields flattened to dotted paths, each with its value (a
 * list as its items' names, comma-separated); empty values are left out. Null when the YAML
 * can't be read the form's way (the view shows the YAML then).
 */
export function summarize(text: string): SummaryFact[] | null {
  let root: YNode;
  try {
    root = parseYamlTree(text);
  } catch {
    return null;
  }
  const out: SummaryFact[] = [];
  const walk = (n: YNode, path: string) => {
    if (n.t === "scalar") {
      if (!isNull(n.raw) && scalarValue(n.raw) !== "") out.push({ path, value: scalarValue(n.raw) });
    } else if (n.t === "list") {
      if (n.items.length) out.push({ path, value: n.items.map(itemLabel).join(", ") });
    } else for (const [k, v] of n.entries) walk(v, path ? `${path}.${k}` : k);
  };
  walk(root, "");
  return out;
}
