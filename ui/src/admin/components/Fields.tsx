import { useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { Checkbox as CheckboxBox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { Badge, IconButton } from "./basics";
import { Icon } from "./Icon";

// Form controls on shadcn/ui. Each has a visible label (or a screen-reader one), its hint
// and error tied to it with aria-describedby, and aria-invalid when there is an error.

function described(id: string, hint?: ReactNode, error?: ReactNode) {
  const ids = [hint ? id + "-hint" : "", error ? id + "-err" : ""].filter(Boolean).join(" ");
  return ids || undefined;
}

/** A field's muted help text. */
export function Hint({ id, children }: { id?: string; children: ReactNode }) {
  return (
    <span id={id} className="text-[0.8125rem] text-muted-foreground">
      {children}
    </span>
  );
}

/** A field's error, in the danger colour. */
export function FieldError({ id, children }: { id?: string; children: ReactNode }) {
  return (
    <span id={id} className="text-[0.8125rem] text-destructive">
      {children}
    </span>
  );
}

function HintAndError({ id, hint, error }: { id: string; hint?: ReactNode; error?: ReactNode }) {
  return (
    <>
      {hint && <Hint id={id + "-hint"}>{hint}</Hint>}
      {error && <FieldError id={id + "-err"}>{error}</FieldError>}
    </>
  );
}

const fieldClass = "gh-admin-field flex min-w-0 flex-col gap-1.5";
const labelClass = "text-sm font-semibold leading-snug";
const monoClass = "font-mono text-[0.8125rem]";
const controlClass = "bg-input-background";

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
  /** Machine text (IDs, URLs, JSON): monospace, and left to right in a right-to-left locale. */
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
    className: cn(controlClass, p.mono && monoClass, p.readOnly && "bg-muted"),
    value: p.value,
    required: p.required,
    readOnly: p.readOnly,
    disabled: p.disabled,
    placeholder: p.placeholder,
    maxLength: p.maxLength,
    autoFocus: p.autoFocus,
    spellCheck: p.mono ? false : undefined,
    dir: p.mono ? "ltr" : undefined,
    "aria-invalid": p.error ? true : undefined,
    "aria-describedby": described(id, p.hint, p.error),
  };
  const control = p.rows ? (
    <Textarea {...common} rows={p.rows} className={cn(common.className, "min-h-20 resize-y [field-sizing:fixed]")} onChange={(e) => p.onChange(e.target.value)} />
  ) : (
    <Input {...common} type={p.type ?? "text"} autoComplete={p.autoComplete} onChange={(e) => p.onChange(e.target.value)} />
  );
  return (
    <div className={fieldClass}>
      <Label htmlFor={id} className={cn(labelClass, p.hideLabel && "sr-only")}>
        {p.label}
        {p.required && <span aria-hidden="true">*</span>}
      </Label>
      {p.suffix ? (
        <div className="flex items-stretch gap-2">
          <div className="min-w-0 flex-1">{control}</div>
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
  /** The raw value behind the label (client_secret_basic), as small mono text under it (RadioCards). */
  code?: string;
  disabled?: boolean;
}

/** A labelled native select (shadcn's NativeSelect): keyboard and screen readers as the platform does them. */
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
    <div className={fieldClass}>
      <Label htmlFor={id} className={cn(labelClass, p.hideLabel && "sr-only")}>
        {p.label}
      </Label>
      <NativeSelect
        id={id}
        className={cn(controlClass, "w-full")}
        value={p.value}
        disabled={p.disabled}
        onChange={(e) => p.onChange(e.target.value as V)}
        aria-invalid={p.error ? true : undefined}
        aria-describedby={described(id, p.hint, p.error)}
      >
        {p.options.map((o) => (
          <NativeSelectOption key={o.value} value={o.value} disabled={o.disabled}>
            {o.label}
          </NativeSelectOption>
        ))}
      </NativeSelect>
      <HintAndError id={id} hint={p.hint} error={p.error} />
    </div>
  );
}

/** An on/off setting as a row: label and description, the switch (role=switch) at the end. */
export function Toggle(p: { label: string; description?: ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId();
  return (
    <div className="gh-admin-toggle-row flex items-center justify-between gap-3 border-t py-2.5">
      <div className="flex min-w-0 flex-col">
        <label id={id + "-l"} htmlFor={id} className="font-semibold">
          {p.label}
        </label>
        {p.description && <Hint id={id + "-d"}>{p.description}</Hint>}
      </div>
      <Switch
        id={id}
        checked={p.checked}
        onCheckedChange={p.onChange}
        disabled={p.disabled}
        aria-labelledby={id + "-l"}
        aria-describedby={p.description ? id + "-d" : undefined}
      />
    </div>
  );
}

/** A checkbox with its label, and an optional description under it (then as a card). */
export function Checkbox(p: { label: ReactNode; description?: ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId();
  return (
    <div
      className={cn(
        "flex items-start gap-2.5",
        p.description ? "rounded-md border px-3 py-2.5 has-[button[data-state=checked]]:border-primary has-[button[data-state=checked]]:bg-bg-accent" : "min-h-9 py-2",
        p.disabled && "opacity-60",
      )}
    >
      <CheckboxBox id={id} className="mt-0.5" checked={p.checked} disabled={p.disabled} onCheckedChange={(v) => p.onChange(v === true)} aria-describedby={p.description ? id + "-d" : undefined} />
      <span className="flex min-w-0 flex-col">
        <label htmlFor={id} className="cursor-pointer leading-snug">
          {p.label}
        </label>
        {p.description && <Hint id={id + "-d"}>{p.description}</Hint>}
      </span>
    </div>
  );
}

/** A group of controls under a legend (a list of Checkboxes). */
export function Fieldset({ legend, children, hint }: { legend: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <fieldset className="m-0 flex min-w-0 flex-col gap-2 border-0 p-0">
      <legend className="mb-1.5 p-0 text-sm font-semibold">{legend}</legend>
      {hint && <Hint>{hint}</Hint>}
      <div className="flex flex-col gap-2">{children}</div>
    </fieldset>
  );
}

/** One choice of several, as cards in a grid (a radio group, so arrow keys move between them). */
export function RadioCards<V extends string>(p: { legend: string; value: V; onChange: (v: V) => void; options: Option<V>[]; disabled?: boolean }) {
  const id = useId();
  return (
    <fieldset className="m-0 flex min-w-0 flex-col gap-2 border-0 p-0">
      <legend id={id} className="mb-1.5 p-0 text-sm font-semibold">
        {p.legend}
      </legend>
      <RadioGroup aria-labelledby={id} value={p.value} onValueChange={(v) => p.onChange(v as V)} disabled={p.disabled} className="grid grid-cols-[repeat(auto-fill,minmax(13rem,1fr))] gap-2">
        {p.options.map((o) => {
          const oid = `${id}-${o.value}`;
          return (
            <label
              key={o.value}
              htmlFor={oid}
              className={cn(
                "flex min-h-12 cursor-pointer items-start gap-2.5 rounded-md border border-border-strong bg-card px-3 py-2.5 transition-colors hover:bg-muted",
                "has-[button[data-state=checked]]:border-primary has-[button[data-state=checked]]:bg-bg-accent has-[button:focus-visible]:ring-[3px] has-[button:focus-visible]:ring-ring/50",
                (p.disabled || o.disabled) && "cursor-default opacity-60",
              )}
            >
              <RadioGroupItem id={oid} value={o.value} disabled={o.disabled} className="mt-0.5" aria-describedby={o.description ? oid + "-d" : undefined} />
              <span className="flex min-w-0 flex-col">
                <span className="font-semibold">{o.label}</span>
                {o.code && (
                  <span className="truncate font-mono text-xs text-muted-foreground" title={o.code}>
                    {o.code}
                  </span>
                )}
                {o.description && <Hint id={oid + "-d"}>{o.description}</Hint>}
              </span>
            </label>
          );
        })}
      </RadioGroup>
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
  /** The label for screen readers only (a form row that shows it already). */
  hideLabel?: boolean;
}) {
  const { t } = useUI();
  const id = useId();
  const box = useRef<HTMLDivElement>(null);
  const set = (i: number, v: string) => p.onChange(p.values.map((x, j) => (j === i ? v : x)));
  const remove = (i: number) => p.onChange(p.values.filter((_, j) => j !== i));
  const add = () => {
    p.onChange([...p.values, ""]);
    requestAnimationFrame(() => box.current?.querySelector<HTMLInputElement>("[data-row]:last-of-type input")?.focus());
  };
  return (
    <div className={fieldClass} role="group" aria-labelledby={id}>
      <span id={id} className={cn(labelClass, p.hideLabel && "sr-only")}>
        {p.label}
      </span>
      {p.hint && <Hint>{p.hint}</Hint>}
      <div className="flex flex-col gap-2" ref={box}>
        {p.values.map((v, i) => {
          const err = p.errors?.[i];
          const rid = `${id}-${i}`;
          return (
            <div key={i} data-row className="flex flex-col gap-1">
              <div className="flex gap-2">
                <Input
                  className={cn(controlClass, "min-w-0 flex-1", p.mono && monoClass)}
                  value={v}
                  placeholder={p.placeholder}
                  disabled={p.disabled}
                  spellCheck={p.mono ? false : undefined}
                  dir={p.mono ? "ltr" : undefined}
                  aria-label={`${p.label} ${i + 1}`}
                  aria-invalid={err ? true : undefined}
                  aria-describedby={err ? rid + "-err" : undefined}
                  onChange={(e) => set(i, e.target.value)}
                />
                <IconButton outline icon="close" label={t("admin.remove_named", { name: v || `${p.label} ${i + 1}` })} disabled={p.disabled} onClick={() => remove(i)} />
              </div>
              {err && <FieldError id={rid + "-err"}>{err}</FieldError>}
            </div>
          );
        })}
      </div>
      {p.error && <FieldError>{p.error}</FieldError>}
      {!p.disabled && (
        <button
          type="button"
          className="inline-flex min-h-8 items-center gap-1.5 self-start rounded-md border border-dashed border-border-strong px-2.5 text-sm font-medium text-primary hover:border-primary hover:bg-bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
          onClick={add}
        >
          <Icon name="plus" />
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
  /** The label for screen readers only (a form row that shows it already). */
  hideLabel?: boolean;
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
    <div className={fieldClass}>
      <Label htmlFor={id} className={cn(labelClass, p.hideLabel && "sr-only")}>
        {p.label}
      </Label>
      <div
        className={cn(
          "flex min-h-9 flex-wrap items-center gap-1 rounded-md border border-input px-2 py-1 shadow-xs",
          controlClass,
          "focus-within:border-ring focus-within:ring-[3px] focus-within:ring-ring/50 dark:bg-input/30",
          p.error && "border-destructive",
          p.disabled && "bg-muted",
        )}
      >
        {p.values.map((v) =>
          p.disabled ? (
            <Badge key={v} mono>
              <bdi dir="ltr">{v}</bdi>
            </Badge>
          ) : (
            <span key={v} className="inline-flex items-center gap-0.5 rounded-full bg-neutral py-0.5 ps-2 pe-0.5 font-mono text-xs font-medium whitespace-nowrap text-neutral-foreground">
              <bdi dir="ltr">{v}</bdi>
              <button
                type="button"
                className="inline-flex size-4 items-center justify-center rounded-full hover:bg-foreground/10 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
                aria-label={t("admin.remove_named", { name: v })}
                onClick={() => p.onChange(p.values.filter((x) => x !== v))}
              >
                <Icon name="close" size={12} className="size-3" />
              </button>
            </span>
          ),
        )}
        {!p.disabled && (
          <input
            id={id}
            className="min-h-7 min-w-32 flex-1 border-0 bg-transparent px-1 font-mono text-[0.8125rem] text-foreground outline-none placeholder:font-sans placeholder:text-muted-foreground"
            value={text}
            placeholder={p.placeholder}
            spellCheck={false}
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
