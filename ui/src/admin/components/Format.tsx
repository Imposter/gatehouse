import { useMemo, type ReactNode } from "react";
import { useUI } from "../../App";
import { eventLabel, eventTone } from "../events";
import {
  authMethodLabel,
  clientTypeLabel,
  countText,
  formatNumber,
  grantTypeLabel,
  nameIdLabel,
  sourceLabel,
  statusLabel,
  statusTone,
  when,
  type CountNoun,
} from "../format";
import { Badge } from "./basics";

// format.ts bound to the page's language, and the cells built on it.

/**
 * The display helpers in the page's language:
 *   const f = useFormat(); f.when(ts).short; f.count(6, "clients"); f.grantType(g)
 */
export function useFormat() {
  const { t, locale } = useUI();
  return useMemo(
    () => ({
      /** A unix time for a table cell: { short, full } (format.ts when). */
      when: (unix?: number) => when(unix, locale),
      number: (n: number) => formatNumber(n, locale),
      /** "6 clients". */
      count: (n: number, noun: CountNoun) => countText(t, n, noun, locale),
      authMethod: (v: string) => authMethodLabel(t, v),
      grantType: (v: string) => grantTypeLabel(t, v),
      clientType: (v: string, form?: "short" | "long") => clientTypeLabel(t, v, form),
      source: (v: string) => sourceLabel(t, v),
      status: (v: string) => statusLabel(t, v),
      nameId: (v: string) => nameIdLabel(t, v),
      event: (v: string) => eventLabel(v, t),
    }),
    [t, locale],
  );
}

/**
 * A date in a table: one line (today the time, this year day and time, older the date), the
 * full date and time in its title, and who did it on a muted second line ("by cli").
 */
export function WhenCell({ unix, by }: { unix?: number; by?: ReactNode }) {
  const f = useFormat();
  const w = f.when(unix);
  const date = unix ? (
    <time className="whitespace-nowrap tabular-nums" dateTime={new Date(unix * 1000).toISOString()} title={w.full}>
      {w.short}
    </time>
  ) : (
    <span className="text-muted-foreground">—</span>
  );
  return by ? <ActorLine by={by}>{date}</ActorLine> : date;
}

/** Something with who did it under it, muted: "Dec 17, 21:51" over "by cli". */
export function ActorLine({ children, by }: { children: ReactNode; by?: ReactNode }) {
  const { t } = useUI();
  return (
    <span className="flex min-w-0 flex-col leading-snug">
      <span className="min-w-0">{children}</span>
      {by !== undefined && by !== null && by !== "" && (
        <span className="truncate text-xs text-muted-foreground">{typeof by === "string" ? t("admin.label.by", { name: by }) : by}</span>
      )}
    </span>
  );
}

/** An audit event's human label as a badge, the raw name in its title. */
export function EventBadge({ name }: { name: string }) {
  const { t } = useUI();
  return (
    <Badge tone={eventTone(name)} title={name}>
      {eventLabel(name, t)}
    </Badge>
  );
}

/** A status as a badge with its usual tone: <StatusBadge status="locked" />. */
export function StatusBadge({ status }: { status: string }) {
  const f = useFormat();
  return <Badge tone={statusTone(status)}>{f.status(status)}</Badge>;
}
