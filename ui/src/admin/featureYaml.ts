// Switching a feature: one field set in the YAML of a setting, as the settings API gives it
// (the value under the key, written by the server: block mappings, {flow} mappings,
// comments). Only the field's line changes; every other line is kept as it is, and the
// server merges the result into the file structurally. No imports, so the tests run this as
// it is.

/** A step of a path in YAML: a key as written in the file ("enabled", or "\"enabled\""). */
const unquote = (k: string) => {
  const s = k.trim();
  if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") return s.slice(1, -1).replace(/''/g, "'");
  if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
    try {
      return JSON.parse(s) as string;
    } catch {
      return s.slice(1, -1);
    }
  }
  return s;
};

const isNull = (v: string) => v === "" || v === "~" || v === "null" || v === "Null" || v === "NULL";
const ignorable = (line: string) => line.trim() === "" || line.trim().startsWith("#");
const indentOf = (line: string) => line.length - line.trimStart().length;

/** Splits " value  # comment" into the value and the comment (with the space before it), outside quotes. */
function splitComment(rest: string): [string, string] {
  let quote = "";
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i];
    if (quote) {
      if (c === quote) quote = "";
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(rest[i - 1]))) {
      let j = i;
      while (j > 0 && /\s/.test(rest[j - 1])) j--;
      return [rest.slice(0, j).trim(), rest.slice(j)];
    }
  }
  return [rest.trim(), ""];
}

/** A mapping entry's line: its indent, key as written, and what follows the colon. */
const entryLine = /^(\s*)("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"{[\-][^:#]*?|-[^\s:#][^:#]*?)\s*:(?:\s(.*))?$/;

// ---- {flow} mappings --------------------------------------------------------------------

interface FlowEntry {
  key: string;
  value: string | FlowEntry[];
}

/** Parses "{a: 1, b: {c: 2}, d: [x, y]}" into its entries (nested mappings parsed, the rest as written). */
export function parseFlow(text: string): FlowEntry[] {
  let i = 0;
  const s = text.trim();
  const ws = () => {
    while (i < s.length && /\s/.test(s[i])) i++;
  };
  // A scalar or [list] up to the next "," or "}" at this depth.
  const raw = (stopAtColon: boolean): string => {
    const start = i;
    let depth = 0;
    let quote = "";
    for (; i < s.length; i++) {
      const c = s[i];
      if (quote) {
        if (c === "\\" && quote === '"') i++;
        else if (c === quote) quote = "";
        continue;
      }
      if (c === '"' || c === "'") quote = c;
      else if (c === "[" || c === "{") depth++;
      else if ((c === "]" || c === "}") && depth > 0) depth--;
      else if (depth === 0 && (c === "," || c === "}")) break;
      else if (depth === 0 && stopAtColon && c === ":" && (i + 1 >= s.length || /[\s,}]/.test(s[i + 1]))) break;
    }
    return s.slice(start, i).trim();
  };
  const map = (): FlowEntry[] => {
    if (s[i] !== "{") throw new Error("not a flow mapping");
    i++;
    const out: FlowEntry[] = [];
    for (;;) {
      ws();
      if (s[i] === "}") {
        i++;
        return out;
      }
      if (i >= s.length) throw new Error("unterminated flow mapping");
      const key = raw(true);
      let value: string | FlowEntry[] = "";
      if (s[i] === ":") {
        i++;
        ws();
        value = s[i] === "{" ? map() : raw(false);
      }
      out.push({ key, value });
      ws();
      if (s[i] === ",") i++;
    }
  };
  const out = map();
  ws();
  if (i < s.length) throw new Error("text after the flow mapping");
  return out;
}

/** Writes entries back as a flow mapping. */
export function writeFlow(entries: FlowEntry[]): string {
  return "{" + entries.map((e) => (typeof e.value === "string" ? `${e.key}: ${e.value}` : `${e.key}: ${writeFlow(e.value)}`)).join(", ") + "}";
}

function nested(path: string[], value: string): string | FlowEntry[] {
  if (path.length === 0) return value;
  return [{ key: path[0], value: nested(path.slice(1), value) }];
}

function setFlow(entries: FlowEntry[], path: string[], value: string): FlowEntry[] {
  const [k, ...rest] = path;
  const out = entries.slice();
  const at = out.findIndex((e) => unquote(e.key) === k);
  if (at < 0) {
    out.push({ key: k, value: nested(rest, value) });
    return out;
  }
  const cur = out[at].value;
  if (rest.length === 0) out[at] = { key: out[at].key, value };
  else if (typeof cur !== "string") out[at] = { key: out[at].key, value: setFlow(cur, rest, value) };
  else out[at] = { key: out[at].key, value: nested(rest, value) };
  return out;
}

// ---- block mappings ---------------------------------------------------------------------

/** The lines of a new block: "a:", "  b: value". */
function block(path: string[], value: string, indent: number): string[] {
  return path.map((k, n) => " ".repeat(indent + 2 * n) + k + ":" + (n === path.length - 1 ? " " + value : ""));
}

/** Sets path in the mapping whose entries are lines[from, to), under an entry at parentIndent (-1: the document). */
function setBlock(lines: string[], from: number, to: number, parentIndent: number, path: string[], value: string): void {
  let indent = -1;
  for (let i = from; i < to; i++) {
    if (!ignorable(lines[i])) {
      indent = indentOf(lines[i]);
      break;
    }
  }
  const [k, ...rest] = path;
  if (indent < 0 || indent <= parentIndent) {
    // No entries yet: the new ones go right under the parent.
    lines.splice(from, 0, ...block(path, value, parentIndent < 0 ? 0 : parentIndent + 2));
    return;
  }
  if (lines[from + (lines.slice(from, to).findIndex((l) => !ignorable(l)))].trimStart().startsWith("- ")) {
    throw new Error("the setting is a list here, not a mapping");
  }
  let last = from;
  for (let i = from; i < to; i++) {
    const line = lines[i];
    if (ignorable(line)) continue;
    last = i;
    if (indentOf(line) !== indent) continue;
    const m = entryLine.exec(line);
    if (!m || unquote(m[2]) !== k) continue;
    // The entry's own lines: those after it that are more indented (comments too).
    let end = i + 1;
    while (end < to && (ignorable(lines[end]) || indentOf(lines[end]) > indent)) end++;
    while (end > i + 1 && lines[end - 1].trim() === "") end--;
    const [v, comment] = splitComment(m[3] ?? "");
    const head = m[1] + m[2] + ":";
    if (rest.length === 0) {
      lines.splice(i, end - i, `${head} ${value}${comment}`);
    } else if (v.startsWith("{")) {
      lines.splice(i, 1, `${head} ${writeFlow(setFlow(parseFlow(v), rest, value))}${comment}`);
    } else if (isNull(v)) {
      lines[i] = head + comment;
      setBlock(lines, i + 1, end, indent, rest, value);
    } else {
      // A scalar where a mapping goes (an odd file): the mapping replaces it.
      lines.splice(i, end - i, `${head} ${writeFlow(nested(rest, value) as FlowEntry[])}${comment}`);
    }
    return;
  }
  lines.splice(last + 1, 0, ...block(path, value, indent));
}

/**
 * The setting's YAML with the field at path (below the setting's key) set to value (YAML
 * text: "true", "open"). Everything else is kept as written. Throws when the YAML has a
 * list where the path needs a mapping, or a flow mapping it can't read.
 */
export function setYamlPath(doc: string, path: string[], value: string): string {
  if (path.length === 0) throw new Error("empty path");
  const lines = doc.replace(/\r\n/g, "\n").replace(/\n+$/, "").split("\n");
  const content = lines.filter((l) => !ignorable(l));
  const out = (ls: string[]) => ls.join("\n").replace(/^\n+/, "") + "\n";
  if (content.length === 0 || (content.length === 1 && (isNull(content[0].trim()) || /^\{\s*\}$/.test(content[0].trim())))) {
    return out([...lines.filter(ignorable).filter((l) => l.trim() !== ""), ...block(path, value, 0)]);
  }
  if (content[0].trim().startsWith("{")) {
    const text = content.join("\n");
    return out([...lines.filter((l) => ignorable(l) && l.trim() !== ""), writeFlow(setFlow(parseFlow(text), path, value))]);
  }
  setBlock(lines, 0, lines.length, -1, path, value);
  return out(lines);
}

/** Where a feature's change goes: the realm's entry or the top level, as the settings editor chooses by default. */
export function featureTarget(s: { source: string; scope: string }, multi: boolean): "top" | "realm" {
  if (!multi || s.scope === "server") return "top";
  if (s.scope === "realm") return "realm";
  return s.source === "top" ? "top" : "realm";
}

/** The new YAML of the setting with a feature's field set: path is from the top ("local.email_code.enabled"). */
export function featureChange(s: { key: string; source: string; scope: string; realm_yaml?: string; top_yaml?: string }, multi: boolean, path: string, value: string) {
  const at = featureTarget(s, multi);
  const steps = path.split(".");
  if (steps[0] !== s.key) throw new Error(`${path} is not under ${s.key}`);
  const current = (at === "realm" ? s.realm_yaml : s.top_yaml) ?? "";
  return { key: s.key, at, yaml: setYamlPath(current, steps.slice(1), value) };
}
