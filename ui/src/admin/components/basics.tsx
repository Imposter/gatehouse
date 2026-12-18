import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from "react";
import { useUI } from "../../App";
import { Avatar as AvatarRoot, AvatarFallback } from "@/components/ui/avatar";
import { Badge as BadgePill } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Spinner } from "@/components/ui/spinner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import { formatNumber, sourceLabel } from "../format";
import { Icon, type IconName } from "./Icon";

// Small building blocks on shadcn/ui: Badge, BadgeList, Avatar, BrandMark, Button,
// IconButton, ButtonLink, PageHeader, Panel, Facts, EmptyState, Loading, Muted.

/** The badge tones: text on its tint. Text says the state; colour repeats it. */
export type Tone = "success" | "danger" | "warning" | "neutral" | "info" | "primary";

/**
 * A pill that names a state: <Badge tone="success">Active</Badge>. One size everywhere, one
 * line; mono for machine tokens (scopes).
 */
export function Badge({ tone = "neutral", children, title, mono }: { tone?: Tone; children: ReactNode; title?: string; mono?: boolean }) {
  return (
    <BadgePill variant={tone} title={title} className={cn(mono && "font-mono")}>
      {children}
    </BadgePill>
  );
}

/**
 * A set of pills that wraps sideways (never one per line). Past `max` (3) it shows that many
 * and "+N", with the full list in the +N's tooltip. label turns a value into its text.
 */
export function BadgeList({
  values,
  label = (v) => v,
  tone = "neutral",
  mono,
  max = 3,
  empty,
}: {
  values: string[];
  label?: (v: string) => string;
  tone?: Tone | ((v: string) => Tone);
  mono?: boolean;
  max?: number;
  /** What an empty list shows (a muted "—" by default). */
  empty?: ReactNode;
}) {
  const { locale } = useUI();
  if (!values.length) return <>{empty ?? <Muted>—</Muted>}</>;
  const shown = values.length > max ? values.slice(0, max) : values;
  const rest = values.length - shown.length;
  const toneOf = (v: string) => (typeof tone === "function" ? tone(v) : tone);
  const all = values.map(label).join(", ");
  return (
    <span className="flex flex-wrap items-center gap-1">
      {shown.map((v) => (
        <Badge key={v} tone={toneOf(v)} mono={mono} title={label(v) !== v ? v : undefined}>
          {label(v)}
        </Badge>
      ))}
      {rest > 0 && (
        <Tooltip>
          <TooltipTrigger asChild>
            <span tabIndex={0} className="rounded-full outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50" aria-label={all}>
              <Badge tone="neutral" title={all}>
                +{formatNumber(rest, locale)}
              </Badge>
            </span>
          </TooltipTrigger>
          <TooltipContent className="max-w-xs">{all}</TooltipContent>
        </Tooltip>
      )}
    </span>
  );
}

/** Where an entity is defined: the configuration file (neutral, read-only) or the database (primary). */
export function SourceBadge({ source }: { source: string }) {
  const { t } = useUI();
  return <Badge tone={source === "config" ? "neutral" : "primary"}>{sourceLabel(t, source)}</Badge>;
}

/** Muted secondary text (a "—" for an empty cell, a note). mono for raw values under a label. */
export function Muted({ children, mono, className }: { children: ReactNode; mono?: boolean; className?: string }) {
  return <span className={cn("text-muted-foreground", mono && "font-mono text-xs break-all", className)}>{children}</span>;
}

/** Up to two initials from a name, or the part of an email before "@". */
export function initials(name: string): string {
  const base = name.includes("@") && !name.includes(" ") ? name.split("@")[0] : name;
  const words = base.split(/[\s._-]+/).filter(Boolean);
  const letters = words.length > 1 ? [words[0], words[words.length - 1]] : [base];
  return letters
    .map((w) => Array.from(w)[0] ?? "")
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

const avatarSize = { s: "size-8 text-xs", m: "size-9 text-xs", l: "size-14 text-lg" };

/** A round badge with a person's initials. Decorative: the name is always written beside it. */
export function Avatar({ name, size = "m" }: { name: string; size?: "s" | "m" | "l" }) {
  return (
    <AvatarRoot className={avatarSize[size]} aria-hidden="true">
      <AvatarFallback className="bg-bg-accent font-semibold tracking-wide text-primary">{initials(name) || "?"}</AvatarFallback>
    </AvatarRoot>
  );
}

/** Gatehouse's flat mark (a green tile with the gatehouse cut out), for when the theme has no logo. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 40 40" className={cn("size-8 shrink-0", className)} aria-hidden="true" focusable="false">
      <rect width="40" height="40" rx="9" className="fill-primary" />
      <path d="M9 29V11h2.6v2.2h2.2V11h2.6v6h7.2v-6h2.6v2.2h2.2V11H31v18zM17.4 29v-5.2a2.6 2.6 0 0 1 5.2 0V29z" fillRule="evenodd" className="fill-primary-foreground" />
    </svg>
  );
}

export type ButtonVariant = "primary" | "secondary" | "danger" | "danger-solid" | "ghost";

const variantOf = {
  primary: "default",
  secondary: "outline",
  danger: "outline",
  "danger-solid": "destructive",
  ghost: "ghost",
} as const;

/** The classes of a console button (for a link or a menu trigger that looks like one). */
export function buttonClass(variant: ButtonVariant = "secondary", small?: boolean, className?: string) {
  return cn(
    buttonVariants({ variant: variantOf[variant], size: small ? "sm" : "default" }),
    "no-underline hover:no-underline",
    variant === "primary" && "hover:bg-primary-hover",
    variant === "danger" && "border-destructive/60 text-destructive hover:bg-danger hover:text-danger-foreground dark:border-destructive/60",
    variant === "danger-solid" && "text-destructive-foreground hover:bg-destructive/90 dark:bg-destructive",
    variant === "ghost" && "text-primary hover:text-primary",
    className,
  );
}

/**
 * A button in the console's styles. variant: primary (one per header or dialog), secondary
 * (default, outline), danger (outline: opens a confirm), danger-solid (only inside a
 * confirm), ghost. small: 32px, for table rows. busy: disabled with a spinner and aria-busy.
 * icon: an icon before the text.
 */
export const Button = forwardRef<
  HTMLButtonElement,
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; small?: boolean; busy?: boolean; icon?: IconName }
>(function Button({ variant = "secondary", small, busy, icon, className, children, type, disabled, ...rest }, ref) {
  return (
    <button ref={ref} type={type ?? "button"} className={buttonClass(variant, small, className)} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {busy ? <Spinner aria-hidden="true" role="presentation" aria-label={undefined} /> : icon && <Icon name={icon} />}
      {children}
    </button>
  );
});

/**
 * A square button with only an icon; label names it (aria-label and tooltip text). ghost
 * (default) for chrome, outline beside an input.
 */
export const IconButton = forwardRef<
  HTMLButtonElement,
  Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children"> & { label: string; icon: IconName; outline?: boolean; small?: boolean }
>(function IconButton({ label, icon, outline, small, className, type, ...rest }, ref) {
  return (
    <button
      ref={ref}
      type={type ?? "button"}
      aria-label={label}
      title={label}
      className={cn(buttonVariants({ variant: outline ? "outline" : "ghost", size: small ? "icon-sm" : "icon" }), !outline && "text-muted-foreground hover:text-foreground", className)}
      {...rest}
    >
      <Icon name={icon} />
    </button>
  );
});

/** A link styled as a button (for actions that go somewhere, like "New client"). */
export function ButtonLink({ href, variant = "secondary", small, icon, children }: { href: string; variant?: ButtonVariant; small?: boolean; icon?: IconName; children: ReactNode }) {
  return (
    <a className={buttonClass(variant, small)} href={href}>
      {icon && <Icon name={icon} />}
      {children}
    </a>
  );
}

/**
 * The top of every view: an optional avatar, the title (the page's only h1), badges beside it,
 * a subtitle under it, and the actions (one primary at most) at the end.
 */
export function PageHeader({
  title,
  subtitle,
  badges,
  actions,
  avatar,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  badges?: ReactNode;
  actions?: ReactNode;
  /** A name to show initials for, before the title (people pages). */
  avatar?: string;
}) {
  return (
    <header className="flex flex-wrap items-center gap-x-4 gap-y-3">
      {avatar !== undefined && <Avatar name={avatar} size="l" />}
      <div className="flex min-w-0 flex-[1_1_16rem] flex-col gap-0.5">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <h1 className="m-0 font-heading text-2xl leading-tight font-semibold tracking-tight break-words text-foreground">{title}</h1>
          {badges}
        </div>
        {subtitle && <p className="m-0 text-sm text-muted-foreground">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

/**
 * A titled card. actions sit at the end of the heading row; note is muted text there instead.
 * flush: no padding around the body, for a DataTable that runs edge to edge.
 */
export function Panel({
  title,
  children,
  actions,
  note,
  flush,
  id,
}: {
  title?: ReactNode;
  children: ReactNode;
  actions?: ReactNode;
  note?: ReactNode;
  flush?: boolean;
  id?: string;
}) {
  const headId = id ? `${id}-h` : undefined;
  const head = !!(title || actions || note);
  return (
    <section
      className={cn("gh-admin-panel min-w-0 scroll-mt-20 rounded-xl border bg-card text-card-foreground shadow-panel", flush && "gh-admin-panel-flush")}
      id={id}
      aria-labelledby={headId}
    >
      {head && (
        <div className={cn("flex min-h-13 flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3", flush && "border-b border-border-subtle")}>
          {title && (
            <h2 id={headId} className="m-0 font-heading text-[0.9375rem] leading-snug font-semibold text-foreground">
              {title}
            </h2>
          )}
          <span className="min-w-0 flex-1" />
          {note && <span className="text-[0.8125rem] text-muted-foreground">{note}</span>}
          {actions}
        </div>
      )}
      <div
        className={cn(
          "gh-admin-panel-body flex min-w-0 flex-col",
          flush ? "gap-0" : cn("gap-3.5 px-4 pb-4", !head && "pt-4"),
          // A table in a padded panel still runs edge to edge.
          !flush && "[&>[data-gh-table]]:-mx-4 [&>[data-gh-table]:last-child]:-mb-4",
        )}
      >
        {children}
      </div>
    </section>
  );
}

/** One fact: a label and its value; mono for IDs and other machine text. */
export interface Fact {
  label: ReactNode;
  value: ReactNode;
  mono?: boolean;
  hidden?: boolean;
}

const factCols = { 1: "", 2: "md:grid-cols-2", 3: "md:grid-cols-3" };

/** Key–value rows (a <dl>). columns: 1 (default), 2 or 3 side by side on wide screens. An empty value is a muted "—". */
export function Facts({ items, columns = 1 }: { items: Fact[]; columns?: 1 | 2 | 3 }) {
  const shown = items.filter((f) => !f.hidden);
  return (
    <dl className={cn("m-0 grid grid-cols-1 gap-x-6 gap-y-2", factCols[columns])}>
      {shown.map((f, i) => {
        const none = f.value === undefined || f.value === null || f.value === "";
        return (
          <div key={i} className="grid grid-cols-[minmax(7rem,max-content)_minmax(0,1fr)] items-baseline gap-4">
            <dt className="text-muted-foreground">{f.label}</dt>
            <dd className={cn("m-0 min-w-0 break-words", f.mono && !none && "font-mono text-[0.8125rem] break-all")}>{none ? <Muted>—</Muted> : f.value}</dd>
          </div>
        );
      })}
    </dl>
  );
}

/** What a list or panel says when it has nothing: a title, a line of help, and an action. */
export function EmptyState({ title, body, action }: { title: ReactNode; body?: ReactNode; action?: ReactNode }) {
  return (
    <Empty className="gap-3 rounded-xl border border-dashed border-border-strong p-7 md:p-8">
      <EmptyHeader className="gap-1">
        <EmptyTitle className="text-sm font-semibold">{title}</EmptyTitle>
        {body && <EmptyDescription className="text-sm">{body}</EmptyDescription>}
      </EmptyHeader>
      {action && <EmptyContent>{action}</EmptyContent>}
    </Empty>
  );
}

/** A polite "Loading…" line. */
export function Loading() {
  const { t } = useUI();
  return (
    <p className="m-0 flex items-center gap-2 py-4 text-muted-foreground" aria-live="polite">
      <Spinner aria-hidden="true" role="presentation" aria-label={undefined} />
      {t("loading")}
    </p>
  );
}
