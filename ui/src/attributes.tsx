import { useUI } from "./App";
import type { AttributeField, AttributeValue } from "./api";

// Custom user attributes as form fields: the fields come from the realm's attribute schema
// (their labels are configured), and the server checks every value again.

/** What the user typed, per attribute: text for strings, numbers and lists; a flag for bools. */
export type AttributeDrafts = Record<string, string | boolean>;

/** The drafts of the fields' current values. */
export function attributeDrafts(fields: AttributeField[]): AttributeDrafts {
  const out: AttributeDrafts = {};
  for (const f of fields) {
    const v = f.value;
    if (f.type === "bool") out[f.name] = v === true;
    else if (Array.isArray(v)) out[f.name] = v.join(", ");
    else out[f.name] = v === null || v === undefined ? "" : String(v);
  }
  return out;
}

/** The values to send: an empty field removes the attribute (null). */
export function attributeValues(fields: AttributeField[], drafts: AttributeDrafts): Record<string, AttributeValue> {
  const out: Record<string, AttributeValue> = {};
  for (const f of fields) {
    const d = drafts[f.name];
    if (f.type === "bool") {
      out[f.name] = d === true;
      continue;
    }
    const text = typeof d === "string" ? d.trim() : "";
    if (text === "") out[f.name] = null;
    else if (f.type === "int") out[f.name] = /^-?\d+$/.test(text) ? Number(text) : text; // the server says what's wrong
    else if (f.type === "string_list")
      out[f.name] = text
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
    else out[f.name] = text;
  }
  return out;
}

export function AttributeInputs({
  fields,
  drafts,
  onChange,
  signup,
}: {
  fields: AttributeField[];
  drafts: AttributeDrafts;
  onChange: (d: AttributeDrafts) => void;
  signup?: boolean;
}) {
  const { t } = useUI();
  return (
    <>
      {fields.map((f) => {
        const id = "f-attr-" + f.name;
        const set = (v: string | boolean) => onChange({ ...drafts, [f.name]: v });
        const hint = [f.description, f.type === "string_list" ? t("attribute.list_hint", { n: String(f.max_items ?? 20) }) : ""]
          .filter(Boolean)
          .join(" ");
        if (f.type === "bool")
          return (
            <label key={f.name} className="gh-check">
              <input type="checkbox" checked={drafts[f.name] === true} onChange={(e) => set(e.target.checked)} />
              {f.label}
            </label>
          );
        return (
          <div key={f.name} className="gh-field">
            <label htmlFor={id}>{f.label}</label>
            <input
              id={id}
              className="gh-input"
              type={f.type === "int" ? "number" : "text"}
              inputMode={f.type === "int" ? "numeric" : "text"}
              step={f.type === "int" ? 1 : undefined}
              value={typeof drafts[f.name] === "string" ? (drafts[f.name] as string) : ""}
              onChange={(e) => set(e.target.value)}
              maxLength={f.type === "string" ? f.max_length : undefined}
              required={signup && f.required}
              aria-describedby={hint ? id + "-hint" : undefined}
            />
            {hint && (
              <p id={id + "-hint"} className="gh-muted gh-small">
                {hint}
              </p>
            )}
          </div>
        );
      })}
    </>
  );
}
