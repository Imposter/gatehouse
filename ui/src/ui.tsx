import { useId, useState, type ComponentProps, type FormEvent, type ReactNode } from "react";
import { Check as Check2, KeyRound } from "lucide-react";
import { ApiError, type PasswordPolicy } from "./api";
import { useCard, useUI } from "./App";
import { passkeyErrorCode } from "./passkeyError";
import type { Strings } from "./strings";
import { cn } from "@/lib/utils";
import { Alert as AlertBox, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field as FieldBox, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";

/**
 * The sign-in and account pages' shared parts, on shadcn/ui. Each keeps its stable gh-*
 * class name (gh-button, gh-input, gh-field, ...) as a hook for a theme's extra CSS; the
 * classes carry no styles of their own. Static looks are Tailwind classes (the CSP forbids
 * inline style attributes).
 */

export function errorCode(e: unknown): string {
  if (e instanceof ApiError) return e.code;
  return passkeyErrorCode(e) ?? "server_error";
}

/** A message from a code: an error (`error.<code>`) or a note (a message id, or text). */
export function Alert({ code, kind = "error" }: { code?: string; kind?: "error" | "info" }) {
  const { t } = useUI();
  if (!code) return null;
  const text = kind === "error" ? t(`error.${code}`) : t(code);
  return (
    <AlertBox
      role={kind === "error" ? "alert" : "status"}
      className={cn(
        "gh-alert rounded-lg",
        kind === "error"
          ? "gh-alert-error border-destructive/25 bg-danger text-danger-foreground"
          : "gh-alert-info border-primary/20 bg-primary/5 text-foreground",
      )}
    >
      <AlertDescription className="text-inherit">{text.startsWith("error.") ? t("error.server_error") : text}</AlertDescription>
    </AlertBox>
  );
}

/** A warning in a card (a loopback app, a device code from a link). */
export function Warning({ children }: { children: ReactNode }) {
  return (
    <AlertBox role="note" className="gh-warning rounded-lg border-warning-foreground/25 bg-warning text-warning-foreground">
      <AlertDescription className="text-inherit">{children}</AlertDescription>
    </AlertBox>
  );
}

type Tone = "primary" | "secondary" | "danger" | "destructive";

const toneClass: Record<Tone, string> = {
  primary: "gh-button-primary font-semibold hover:bg-primary-hover",
  secondary: "gh-button-secondary border-input bg-card hover:bg-muted dark:bg-card dark:hover:bg-muted",
  danger:
    "gh-button-danger border-destructive/50 bg-card text-destructive hover:bg-danger hover:text-danger-foreground dark:border-destructive/50 dark:bg-card dark:hover:bg-danger",
  destructive: "gh-button-danger font-semibold",
};
const toneVariant: Record<Tone, "default" | "outline" | "destructive"> = {
  primary: "default",
  secondary: "outline",
  danger: "outline",
  destructive: "destructive",
};

/**
 * A button: primary (one per form or card), secondary, danger (outlined; it opens a
 * confirmation) or destructive (solid; only inside the confirmation). Full height in a
 * sign-in card, 40px on the account page, 32px with `small` in a list row.
 */
export function Btn({
  tone = "secondary",
  small,
  block,
  className,
  ...props
}: ComponentProps<typeof Button> & { tone?: Tone; small?: boolean; block?: boolean }) {
  const { wide } = useCard();
  return (
    <Button
      variant={toneVariant[tone]}
      size={small ? "sm" : "default"}
      className={cn(
        "gh-button",
        toneClass[tone],
        small ? "gh-button-small" : wide ? "h-10 px-4" : "h-11 px-4 text-[0.9375rem]",
        block && "w-full",
        className,
      )}
      {...props}
    />
  );
}

const linkClass =
  "gh-link rounded-sm font-medium text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50";

/** A quiet text link. */
export function TextLink({ className, ...props }: ComponentProps<"a">) {
  return <a className={cn(linkClass, className)} {...props} />;
}

/** A button that reads as a text link. */
export function LinkButton({ className, ...props }: ComponentProps<"button">) {
  return <button type="button" className={cn(linkClass, "cursor-pointer text-start", className)} {...props} />;
}

/** Muted text under a heading or beside a value. */
export function Muted({ className, ...props }: ComponentProps<"p">) {
  return <p className={cn("gh-muted text-sm text-muted-foreground", className)} {...props} />;
}

export function Field(props: {
  label: string;
  type?: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete?: string;
  hint?: string;
  autoFocus?: boolean;
  inputMode?: "numeric" | "text" | "email";
  minLength?: number;
  maxLength?: number;
  required?: boolean;
  /** Beside the label, at the end (the password's "Forgot password?"). */
  aside?: ReactNode;
}) {
  const { wide } = useCard();
  // useId, not the label: \W strips every non-Latin letter, so in ja, zh-Hans or ar
  // two labels could give the same id.
  const id = "f-" + useId().replace(/[^\w-]/g, "");
  return (
    <FieldBox className="gh-field gap-1.5">
      {props.aside ? (
        <div className="flex items-baseline justify-between gap-3">
          <FieldLabel htmlFor={id}>{props.label}</FieldLabel>
          <span className="text-[0.8125rem]">{props.aside}</span>
        </div>
      ) : (
        <FieldLabel htmlFor={id}>{props.label}</FieldLabel>
      )}
      <Input
        id={id}
        className={cn("gh-input bg-input-background dark:bg-input-background", wide ? "h-10" : "h-11 text-base md:text-base")}
        type={props.type ?? "text"}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        autoComplete={props.autoComplete}
        autoFocus={props.autoFocus}
        inputMode={props.inputMode}
        minLength={props.minLength}
        maxLength={props.maxLength}
        required={props.required ?? true}
        aria-describedby={props.hint ? id + "-hint" : undefined}
      />
      {props.hint && (
        <FieldDescription id={id + "-hint"} className="gh-muted text-[0.8125rem]">
          {props.hint}
        </FieldDescription>
      )}
    </FieldBox>
  );
}

/** A labelled native select. */
export function SelectField({
  id,
  label,
  value,
  onChange,
  options,
  disabled,
  ariaLabel,
  small,
}: {
  id: string;
  label?: string;
  /** For a select without a visible label (one in a list row). */
  ariaLabel?: string;
  /** The row size, in a list. */
  small?: boolean;
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string; lang?: string }[];
  disabled?: boolean;
}) {
  const select = (
    <NativeSelect
      id={id}
      size={small ? "sm" : "default"}
      className={cn("gh-select bg-input-background dark:bg-input-background", !small && "h-10")}
      value={value}
      disabled={disabled}
      aria-label={label ? undefined : ariaLabel}
      onChange={(e) => onChange(e.target.value)}
    >
      {options.map((o) => (
        <NativeSelectOption key={o.value} value={o.value} lang={o.lang}>
          {o.label}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  );
  if (!label) return select;
  return (
    <FieldBox className="gh-field gap-1.5">
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {select}
    </FieldBox>
  );
}

/** A checkbox with its label. */
export function Check({ id, checked, onChange, children }: { id?: string; checked: boolean; onChange: (v: boolean) => void; children: ReactNode }) {
  const own = useId();
  const cid = id ?? "c" + own.replace(/:/g, "");
  return (
    <div className="gh-check flex items-center gap-2.5">
      <Checkbox id={cid} checked={checked} onCheckedChange={(v) => onChange(v === true)} className="size-[1.125rem] bg-input-background" />
      <label htmlFor={cid} className="cursor-pointer text-sm leading-snug">
        {children}
      </label>
    </div>
  );
}

/** A form whose submit handler is async; it disables itself while busy and shows errors. */
export function Form({
  onSubmit,
  children,
  submit,
  secondary,
  danger,
}: {
  danger?: boolean;
  onSubmit: () => Promise<void>;
  children: ReactNode;
  submit: string;
  secondary?: ReactNode;
}) {
  const { wide } = useCard();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  async function handle(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(undefined);
    try {
      await onSubmit();
    } catch (x) {
      setErr(errorCode(x));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="gh-form flex flex-col gap-4" onSubmit={handle} noValidate={false}>
      <Alert code={err} />
      {children}
      <div className={cn("gh-actions flex gap-2", wide ? "flex-wrap items-center" : "mt-1 flex-col")}>
        <Btn tone={danger ? "danger" : "primary"} type="submit" disabled={busy} block={!wide}>
          {submit}
        </Btn>
        {secondary}
      </div>
    </form>
  );
}

/** The row of buttons at the foot of a card (consent, sign-out): they share its width. */
export function CardActions({ children }: { children: ReactNode }) {
  const { wide } = useCard();
  return <div className={cn("gh-actions flex gap-2.5", wide ? "flex-wrap justify-end" : "*:flex-1")}>{children}</div>;
}

/** "or", between ways to sign in. */
export function Divider({ children }: { children: ReactNode }) {
  return (
    <div className="gh-divider flex items-center gap-3 text-[0.8125rem] text-muted-foreground">
      <span className="h-px flex-1 bg-border" aria-hidden="true" />
      {children}
      <span className="h-px flex-1 bg-border" aria-hidden="true" />
    </div>
  );
}

/** A stack of full-width choices (providers, a passkey, organizations). */
export function Stack({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("gh-stack flex flex-col gap-2.5", className)}>{children}</div>;
}

export type PillTone = "neutral" | "success" | "warning" | "danger" | "info" | "primary";

const pillTone: Record<PillTone, string> = {
  neutral: "bg-neutral text-neutral-foreground",
  success: "bg-success text-success-foreground",
  warning: "bg-warning text-warning-foreground",
  danger: "bg-danger text-danger-foreground",
  info: "bg-info text-info-foreground",
  primary: "bg-primary/10 text-primary",
};

/** A status pill: one line, one size, a tone. */
export function Pill({ tone = "neutral", mono, title, children }: { tone?: PillTone; mono?: boolean; title?: string; children: ReactNode }) {
  return (
    <Badge variant="secondary" title={title} className={cn("gh-badge", `gh-badge-${tone}`, pillTone[tone], mono && "font-mono")}>
      {children}
    </Badge>
  );
}

/** Pills side by side, wrapping; past `max`, the rest as "+N" (all of them in its tooltip). */
export function Pills({ items, tone, mono, max = 3 }: { items: string[]; tone?: PillTone; mono?: boolean; max?: number }) {
  if (items.length === 0) return null;
  const shown = items.length > max ? items.slice(0, max) : items;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {shown.map((x) => (
        <Pill key={x} tone={tone} mono={mono}>
          {x}
        </Pill>
      ))}
      {items.length > shown.length && (
        <Pill tone="neutral" title={items.join(", ")}>
          +{items.length - shown.length}
        </Pill>
      )}
    </span>
  );
}

/** A date on one line, short, or how long ago (`ago`); the full date and time in its tooltip. */
export function When({ unix, ago }: { unix: number; ago?: boolean }) {
  const { fmt } = useUI();
  if (!unix) return <span className="text-muted-foreground">—</span>;
  return (
    <time className="whitespace-nowrap tabular-nums" dateTime={new Date(unix * 1000).toISOString()} title={fmt.dateTime(unix)}>
      {ago ? fmt.ago(unix) : fmt.short(unix)}
    </time>
  );
}

/** A message with a date in it ("Last used {when}"): the date as <When>, wherever the language puts it. */
export function WhenIn({ text, unix, ago }: { text: string; unix: number; ago?: boolean }) {
  const [before, after = ""] = text.split(WhenIn.mark);
  return (
    <>
      {before}
      <When unix={unix} ago={ago} />
      {after}
    </>
  );
}
WhenIn.mark = "\u2063";

/** A settings section: its label beside its content on wide screens, above it on narrow ones. */
export function Section({ title, children, id }: { title: string; children: ReactNode; id?: string }) {
  return (
    <section
      id={id}
      className="gh-section grid gap-3 border-t border-border py-6 first:border-t-0 first:pt-2 last:pb-0 min-[44rem]:grid-cols-[12.5rem_minmax(0,1fr)] min-[44rem]:gap-x-8"
    >
      <h2 className="text-xs font-semibold tracking-[0.08em] text-muted-foreground uppercase min-[44rem]:pt-1">{title}</h2>
      <div className="gh-section-body flex min-w-0 flex-col items-start gap-4 *:w-full [&>.gh-button]:w-auto">{children}</div>
    </section>
  );
}

/** A small heading inside a section (Invitations, Members of ...). */
export function SubHeading({ children }: { children: ReactNode }) {
  return <h3 className="text-sm font-semibold">{children}</h3>;
}

/** A list of things with actions (sessions, passkeys, apps, members). */
export function List({ children }: { children: ReactNode }) {
  return <ul className="gh-list flex flex-col">{children}</ul>;
}

/**
 * One row: its name (and pills) on the first line, details in muted text below, each one
 * unbroken; the actions at the end. On a narrow screen the actions wrap under it.
 */
export function Item({ title, pills, meta, actions, children }: { title: ReactNode; pills?: ReactNode; meta?: ReactNode[]; actions?: ReactNode; children?: ReactNode }) {
  const details = (meta ?? []).filter((m) => m !== null && m !== undefined && m !== false && m !== "");
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t border-border-subtle py-3 first:border-t-0 first:pt-0 last:pb-0">
      <div className="min-w-0 flex-1 basis-32">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <span className="gh-strong min-w-0 truncate font-medium" title={typeof title === "string" ? title : undefined}>
            {title}
          </span>
          {pills}
        </div>
        {details.length > 0 && (
          // Each detail has a dot before it; the dot that starts a line falls outside the
          // clipped box, so a wrapped line doesn't begin with one.
          <div className="mt-0.5 overflow-hidden text-sm text-muted-foreground">
            <div className="-ms-4 flex flex-wrap">
              {details.map((d, i) => (
                <span key={i} className="relative min-w-0 ps-4 whitespace-nowrap before:absolute before:start-1.5 before:content-['·'_/_'']">
                  {d}
                </span>
              ))}
            </div>
          </div>
        )}
        {children}
      </div>
      {actions && <div className="gh-actions flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </li>
  );
}

/**
 * An outlined danger button that asks first: a dialog says what happens, and its solid
 * button does it. `confirmWord`, when given, must be typed before it can.
 */
export function ConfirmButton({
  label,
  title,
  body,
  confirm,
  onConfirm,
  disabled,
  small,
  confirmWord,
  children,
  quiet,
  ariaLabel,
  className,
}: {
  /** A plain button, where red ones would crowd a list; the dialog's is still red. */
  quiet?: boolean;
  ariaLabel?: string;
  className?: string;
  label: string;
  title: string;
  body: string;
  confirm?: string;
  onConfirm: () => Promise<unknown> | void;
  disabled?: boolean;
  small?: boolean;
  confirmWord?: string;
  children?: ReactNode;
}) {
  const { t } = useUI();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const [typed, setTyped] = useState("");
  const typedId = useId().replace(/:/g, "");
  const ready = !confirmWord || typed.trim().toLowerCase() === confirmWord;
  const run = async () => {
    setBusy(true);
    setErr(undefined);
    try {
      await onConfirm();
      setOpen(false);
    } catch (e) {
      setErr(errorCode(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <AlertDialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) (setErr(undefined), setTyped(""));
      }}
    >
      {/* A Trigger, so Radix hands focus back to this button when the dialog closes. */}
      <AlertDialogTrigger asChild>
        <Btn tone={quiet ? "secondary" : "danger"} small={small} disabled={disabled} aria-label={ariaLabel} className={className}>
          {label}
        </Btn>
      </AlertDialogTrigger>
      <AlertDialogContent className="gap-5 rounded-2xl bg-card shadow-dialog">
        <AlertDialogHeader>
          <AlertDialogTitle className="font-heading">{title}</AlertDialogTitle>
          <AlertDialogDescription>{body}</AlertDialogDescription>
        </AlertDialogHeader>
        {children}
        {confirmWord && (
          <div className="flex flex-col gap-1.5">
            <label htmlFor={typedId} className="text-sm font-medium">
              {t("account.delete_confirm", { word: confirmWord })}
            </label>
            <Input id={typedId} className="gh-input h-10" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
          </div>
        )}
        <Alert code={err} />
        <AlertDialogFooter>
          <AlertDialogCancel className="gh-button gh-button-secondary h-10" disabled={busy}>
            {t("account.cancel")}
          </AlertDialogCancel>
          <Button variant="destructive" className="gh-button gh-button-danger h-10 font-semibold" disabled={busy || !ready} onClick={run}>
            {confirm ?? label}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/** The hint under a new-password field: what the policy asks for, in plain words. */
export function passwordHint(t: Strings, p: PasswordPolicy): string {
  const parts = [t("password.hint", { n: String(p.min_length) })];
  if (p.require_classes) parts.push(t("password.hint_classes", { n: String(p.require_classes) }));
  parts.push(t(p.breach_check ? "password.hint_breach" : "password.hint_common"));
  return parts.join(" ");
}

/** A key, for passkey buttons. Decorative: the button's text says what it does. */
export function KeyIcon() {
  return <KeyRound className="gh-icon text-muted-foreground" aria-hidden="true" />;
}

/** A scope's words ("See your email address"); an unknown scope as itself. */
export function scopeLabel(t: Strings, s: string) {
  const k = `scope.${s}`;
  return t(k) === k ? s : t(k);
}

/** A line of what an app asks for; a scope Gatehouse has no words for shows as itself, in mono. */
export interface Ask {
  text: string;
  raw?: boolean;
}

/** A scope's line: its words, or the scope itself. */
export function scopeAsk(t: Strings, s: string): Ask {
  const text = scopeLabel(t, s);
  return { text, raw: text === s };
}

/** What an app asks for, as a list of checked lines (consent, device approval). */
export function ScopeList({ heading, items }: { heading: string; items: Ask[] }) {
  if (items.length === 0) return null;
  return (
    <div>
      <h2 className="mb-1 text-xs font-semibold tracking-[0.06em] text-muted-foreground uppercase">{heading}</h2>
      <ul className="gh-scopes">
        {items.map((s) => (
          <li key={s.text} className="flex items-center gap-3 border-t border-border-subtle py-3 text-sm font-medium">
            <span className="inline-flex size-7 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary" aria-hidden="true">
              <Check2 className="size-4" strokeWidth={2.25} />
            </span>
            <span className={cn("min-w-0 break-words", s.raw && "font-mono text-[0.8125rem]")}>{s.text}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
