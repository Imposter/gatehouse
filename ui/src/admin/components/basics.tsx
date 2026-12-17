import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from "react";
import { useUI } from "../../App";
import { Icon, type IconName } from "./Icon";

// Small building blocks: Badge, Avatar, Button, PageHeader, Panel, Facts, EmptyState, Loading.

/** The status tones (text on a tint), plus the accent. Text says the state; colour repeats it. */
export type Tone = "success" | "danger" | "warning" | "neutral" | "info" | "accent";

/** A pill that names a state: <Badge tone="success">Active</Badge>. */
export function Badge({ tone = "neutral", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`gh-badge gh-badge-${tone}`} title={title}>
      {children}
    </span>
  );
}

/** Where an entity is defined: the configuration file (neutral, read-only) or the database (accent). */
export function SourceBadge({ source }: { source: string }) {
  const { t } = useUI();
  return <Badge tone={source === "config" ? "neutral" : "accent"}>{t(source === "config" ? "admin.source.config" : "admin.source.database")}</Badge>;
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

/** A round badge with a person's initials. Decorative: the name is always written beside it. */
export function Avatar({ name, size = "m" }: { name: string; size?: "s" | "m" | "l" }) {
  return (
    <span className={`gh-admin-avatar gh-admin-avatar-${size}`} aria-hidden="true">
      {initials(name) || "?"}
    </span>
  );
}

export type ButtonVariant = "primary" | "secondary" | "danger" | "danger-solid" | "ghost";

/**
 * A button in the console's styles. variant: primary (one per header or dialog), secondary
 * (default), danger (outline: opens a confirm), danger-solid (only inside a confirm), ghost.
 * small: 32px, for table rows. busy: disabled, with aria-busy. icon: an icon before the text.
 */
export const Button = forwardRef<
  HTMLButtonElement,
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; small?: boolean; busy?: boolean; icon?: IconName }
>(function Button({ variant = "secondary", small, busy, icon, className, children, type, disabled, ...rest }, ref) {
  const cls = ["gh-button", `gh-admin-button-${variant}`, variant === "primary" ? "gh-button-primary" : "", small ? "gh-button-small" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");
  return (
    <button ref={ref} type={type ?? "button"} className={cls} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {icon && <Icon name={icon} size={small ? 16 : 18} />}
      {children}
    </button>
  );
});

/** A link styled as a button (for actions that go somewhere, like "New client"). */
export function ButtonLink({ href, variant = "secondary", small, children }: { href: string; variant?: ButtonVariant; small?: boolean; children: ReactNode }) {
  const cls = ["gh-button", `gh-admin-button-${variant}`, variant === "primary" ? "gh-button-primary" : "", small ? "gh-button-small" : ""].filter(Boolean).join(" ");
  return (
    <a className={cls} href={href}>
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
    <header className="gh-admin-pagehead">
      {avatar !== undefined && <Avatar name={avatar} size="l" />}
      <div className="gh-admin-pagehead-text">
        <div className="gh-admin-pagehead-title">
          <h1>{title}</h1>
          {badges}
        </div>
        {subtitle && <p className="gh-admin-pagehead-sub">{subtitle}</p>}
      </div>
      {actions && <div className="gh-admin-pagehead-actions">{actions}</div>}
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
  return (
    <section className={flush ? "gh-admin-panel gh-admin-panel-flush" : "gh-admin-panel"} id={id} aria-labelledby={headId}>
      {(title || actions || note) && (
        <div className="gh-admin-panel-head">
          {title && <h2 id={headId}>{title}</h2>}
          <span className="gh-admin-grow" />
          {note && <span className="gh-admin-panel-note">{note}</span>}
          {actions}
        </div>
      )}
      <div className="gh-admin-panel-body">{children}</div>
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

/** Key–value rows (a <dl>). columns: 1 (default), 2 or 3 side by side on wide screens. */
export function Facts({ items, columns = 1 }: { items: Fact[]; columns?: 1 | 2 | 3 }) {
  const shown = items.filter((f) => !f.hidden);
  return (
    <dl className={`gh-admin-facts gh-admin-facts-${columns}`}>
      {shown.map((f, i) => (
        <div key={i} className="gh-admin-fact">
          <dt>{f.label}</dt>
          <dd className={f.mono ? "gh-admin-mono" : undefined}>{f.value ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

/** What a list or panel says when it has nothing: a title, a line of help, and an action. */
export function EmptyState({ title, body, action }: { title: ReactNode; body?: ReactNode; action?: ReactNode }) {
  return (
    <div className="gh-admin-empty">
      <strong>{title}</strong>
      {body && <span className="gh-admin-muted">{body}</span>}
      {action}
    </div>
  );
}

/** A polite "Loading…" line. */
export function Loading() {
  const { t } = useUI();
  return (
    <p className="gh-admin-loading" aria-live="polite">
      {t("loading")}
    </p>
  );
}
