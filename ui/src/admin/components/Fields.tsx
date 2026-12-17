import { useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { Icon } from "./Icon";

// Form controls. Each has a visible label (or a screen-reader one), its hint and error tied
// to it with aria-describedby, and aria-invalid when there is an error.

function described(id: string, hint?: ReactNode, error?: ReactNode) {
  const ids = [hint ? id + "-hint" : "", error ? id + "-err" : ""].filter(Boolean).join(" ");
  return ids || undefined;
}

function HintAndError({ id, hint, error }: { id: string; hint?: ReactNode; error?: ReactNode }) {
  return (
    <>
      {hint && (
        <span id={id + "-hint"} className="gh-admin-hint">
          {hint}
        </span>
      )}
      {error && (
        <span id={id + "-err"} className="gh-admin-field-error">
          {error}
        </span>
      )}
    </>
  );
}

export interface FieldProps {
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: "text" | "email" | "url" | "search" | "password" | "number" | "tel";
  hint?: ReactNode;
  error?: ReactNode;
  required?: boolean;
  readOnly?: boolean;
  disabled?: boolean;
  placeholder?: string;
  autoComplete?: string;
  /** A textarea of this many rows instead of an input. */
  rows?: number;
  maxLength?: number;
  /** Machine text (IDs, URLs, JSON): monospace. */
  mono?: boolean;
  /** The label for screen readers only (a search box with a placeholder). */
  hideLabel?: boolean;
  /** Something after the input on the same row (a Copy button). */
  suffix?: ReactNode;
  autoFocus?: boolean;
  id?: string;
}

/** A labelled text input (or textarea with rows), with a hint and an error under it. */
export function Field(p: FieldProps) {
  const auto = useId();
  const id = p.id ?? auto;
  const common = {
    id,
    className: p.mono ? "gh-input gh-admin-mono" : "gh-input",
    value: p.value,
    required: p.required,
    readOnly: p.readOnly,
    disabled: p.disabled,
    placeholder: p.placeholder,
    maxLength: p.maxLength,
    autoFocus: p.autoFocus,
    "aria-invalid": p.error ? true : undefined,
    "aria-describedby": described(id, p.hint, p.error),
  };
  const control = p.rows ? (
    <textarea {...common} rows={p.rows} onChange={(e) => p.onChange(e.target.value)} spellCheck={p.mono ? false : undefined} />
  ) : (
    <input {...common} type={p.type ?? "text"} autoComplete={p.autoComplete} onChange={(e) => p.onChange(e.target.value)} spellCheck={p.mono ? false : undefined} />
  );
  return (
    <div className="gh-admin-field">
      <label htmlFor={id} className={p.hideLabel ? "gh-admin-sr" : undefined}>
        {p.label}
        {p.required && <span aria-hidden="true"> *</span>}
      </label>
      {p.suffix ? (
        <div className="gh-admin-copyrow">
          {control}
          {p.suffix}
        </div>
      ) : (
        control
      )}
      <HintAndError id={id} hint={p.hint} error={p.error} />
    </div>
  );
}

export interface Option<V extends string = string> {
  value: V;
  label: string;
  description?: string;
  disabled?: boolean;
}

/** A labelled native select. */
export function Select<V extends string>(p: {
  label: string;
  value: V;
  onChange: (v: V) => void;
  options: Option<V>[];
  hint?: ReactNode;
  error?: ReactNode;
  hideLabel?: boolean;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="gh-admin-field">
      <label htmlFor={id} className={p.hideLabel ? "gh-admin-sr" : undefined}>
        {p.label}
      </label>
      <select
        id={id}
        className="gh-select"
        value={p.value}
        disabled={p.disabled}
        onChange={(e) => p.onChange(e.target.value as V)}
        aria-invalid={p.error ? true : undefined}
        aria-describedby={described(id, p.hint, p.error)}
      >
        {p.options.map((o) => (
          <option key={o.value} value={o.value} disabled={o.disabled}>
            {o.label}
          </option>
        ))}
      </select>
      <HintAndError id={id} hint={p.hint} error={p.error} />
    </div>
  );
}

/** An on/off setting as a row: label and description, the switch (role=switch) at the end. */
export function Toggle(p: { label: string; description?: ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId();
  return (
    <div className="gh-admin-toggle-row">
      <div className="gh-admin-toggle-text">
        <span id={id + "-l"} className="gh-admin-toggle-label">
          {p.label}
        </span>
        {p.description && (
          <span id={id + "-d"} className="gh-admin-hint">
            {p.description}
          </span>
        )}
      </div>
      <button
        type="button"
        role="switch"
        className="gh-admin-switch"
        aria-checked={p.checked}
        aria-labelledby={id + "-l"}
        aria-describedby={p.description ? id + "-d" : undefined}
        disabled={p.disabled}
        onClick={() => p.onChange(!p.checked)}
      >
        <span className="gh-admin-switch-knob" />
      </button>
    </div>
  );
}

/** A checkbox with its label, and an optional description under it. */
export function Checkbox(p: { label: ReactNode; description?: ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <label className={p.description ? "gh-admin-check gh-admin-check-card" : "gh-admin-check"}>
      <input type="checkbox" checked={p.checked} disabled={p.disabled} onChange={(e) => p.onChange(e.target.checked)} />
      <span className="gh-admin-check-text">
        <span>{p.label}</span>
        {p.description && <span className="gh-admin-hint">{p.description}</span>}
      </span>
    </label>
  );
}

/** A group of controls under a legend (a list of Checkboxes). */
export function Fieldset({ legend, children, hint }: { legend: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <fieldset className="gh-admin-fieldset">
      <legend>{legend}</legend>
      {hint && <span className="gh-admin-hint">{hint}</span>}
      <div className="gh-admin-fieldset-body">{children}</div>
    </fieldset>
  );
}

/** One choice of several, as cards in a grid (radio inputs, so arrow keys move between them). */
export function RadioCards<V extends string>(p: { legend: string; value: V; onChange: (v: V) => void; options: Option<V>[]; disabled?: boolean }) {
  const name = useId();
  return (
    <fieldset className="gh-admin-fieldset">
      <legend>{p.legend}</legend>
      <div className="gh-admin-radiocards">
        {p.options.map((o) => (
          <label key={o.value} className="gh-admin-radiocard">
            <input type="radio" name={name} value={o.value} checked={p.value === o.value} disabled={p.disabled || o.disabled} onChange={() => p.onChange(o.value)} />
            <span className="gh-admin-check-text">
              <span className="gh-admin-strong">{o.label}</span>
              {o.description && <span className="gh-admin-hint">{o.description}</span>}
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

/**
 * A list of values, one input per row with Remove, and "+ Add" (redirect URIs). errors holds
 * one message per row (undefined where the row is fine); error is for the list as a whole.
 */
export function ListField(p: {
  label: string;
  values: string[];
  onChange: (v: string[]) => void;
  addLabel: string;
  errors?: (string | undefined)[];
  error?: ReactNode;
  hint?: ReactNode;
  placeholder?: string;
  mono?: boolean;
  disabled?: boolean;
}) {
  const { t } = useUI();
  const id = useId();
  const box = useRef<HTMLDivElement>(null);
  const set = (i: number, v: string) => p.onChange(p.values.map((x, j) => (j === i ? v : x)));
  const remove = (i: number) => p.onChange(p.values.filter((_, j) => j !== i));
  const add = () => {
    p.onChange([...p.values, ""]);
    requestAnimationFrame(() => box.current?.querySelector<HTMLInputElement>(".gh-admin-listfield-row:last-of-type input")?.focus());
  };
  return (
    <div className="gh-admin-field" role="group" aria-labelledby={id}>
      <span id={id} className="gh-admin-label">
        {p.label}
      </span>
      {p.hint && <span className="gh-admin-hint">{p.hint}</span>}
      <div className="gh-admin-listfield" ref={box}>
        {p.values.map((v, i) => {
          const err = p.errors?.[i];
          const rid = `${id}-${i}`;
          return (
            <div key={i} className="gh-admin-listfield-item">
              <div className="gh-admin-listfield-row">
                <input
                  className={p.mono ? "gh-input gh-admin-mono" : "gh-input"}
                  value={v}
                  placeholder={p.placeholder}
                  disabled={p.disabled}
                  aria-label={`${p.label} ${i + 1}`}
                  aria-invalid={err ? true : undefined}
                  aria-describedby={err ? rid + "-err" : undefined}
                  onChange={(e) => set(i, e.target.value)}
                />
                <button type="button" className="gh-button gh-admin-iconbutton-boxed" aria-label={t("admin.remove_named", { name: v || `${p.label} ${i + 1}` })} disabled={p.disabled} onClick={() => remove(i)}>
                  <Icon name="close" size={16} />
                </button>
              </div>
              {err && (
                <span id={rid + "-err"} className="gh-admin-field-error">
                  {err}
                </span>
              )}
            </div>
          );
        })}
      </div>
      {p.error && <span className="gh-admin-field-error">{p.error}</span>}
      {!p.disabled && (
        <button type="button" className="gh-admin-addrow" onClick={add}>
          <Icon name="plus" size={16} />
          {p.addLabel}
        </button>
      )}
    </div>
  );
}

/**
 * Short tokens (scopes, email domains) as chips with Remove, and an input that adds one on
 * Enter or comma (Backspace on an empty input removes the last). suggestions offers known
 * values in a datalist.
 */
export function ChipsField(p: {
  label: string;
  values: string[];
  onChange: (v: string[]) => void;
  placeholder?: string;
  suggestions?: string[];
  hint?: ReactNode;
  error?: ReactNode;
  disabled?: boolean;
}) {
  const { t } = useUI();
  const id = useId();
  const [text, setText] = useState("");
  const add = (raw: string) => {
    const vs = raw
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter((s) => s && !p.values.includes(s));
    if (vs.length) p.onChange([...p.values, ...Array.from(new Set(vs))]);
    setText("");
  };
  return (
    <div className="gh-admin-field">
      <label htmlFor={id}>{p.label}</label>
      <div className={p.error ? "gh-admin-chips gh-admin-chips-invalid" : "gh-admin-chips"}>
        {p.values.map((v) => (
          <span key={v} className="gh-admin-chip">
            {v}
            {!p.disabled && (
              <button type="button" aria-label={t("admin.remove_named", { name: v })} onClick={() => p.onChange(p.values.filter((x) => x !== v))}>
                <Icon name="close" size={12} />
              </button>
            )}
          </span>
        ))}
        {!p.disabled && (
          <input
            id={id}
            value={text}
            placeholder={p.placeholder}
            list={p.suggestions?.length ? id + "-list" : undefined}
            aria-invalid={p.error ? true : undefined}
            aria-describedby={described(id, p.hint, p.error)}
            onChange={(e) => (e.target.value.endsWith(",") ? add(e.target.value) : setText(e.target.value))}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                add(text);
              } else if (e.key === "Backspace" && !text && p.values.length) {
                p.onChange(p.values.slice(0, -1));
              }
            }}
            onBlur={() => text && add(text)}
          />
        )}
      </div>
      {p.suggestions?.length ? (
        <datalist id={id + "-list"}>
          {p.suggestions
            .filter((s) => !p.values.includes(s))
            .map((s) => (
              <option key={s} value={s} />
            ))}
        </datalist>
      ) : null}
      <HintAndError id={id} hint={p.hint} error={p.error} />
    </div>
  );
}
