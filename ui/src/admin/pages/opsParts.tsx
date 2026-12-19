import { useEffect, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { cn } from "@/lib/utils";
import { useOps, type OpsApi } from "../api/ops";
import { durationParts } from "../opsMath";
import { link } from "../route";
import { Muted } from "../components";

// Pieces the Operations pages share: stat tiles, the "needs attention" list, headings between
// panels, code blocks, durations, and user names in place of IDs. Dates are the components'
// WhenCell and useFormat().when.

const tileClass = "flex h-full min-w-0 flex-col gap-1 rounded-xl border bg-card px-5 py-4.5 text-card-foreground shadow-panel max-md:px-4 max-md:py-3.5";

/** A tile: a label, a big number and a note under it ("12 disabled"); a link when href is given. */
export function StatTile({ label, value, note, href, danger }: { label: string; value: ReactNode; note?: ReactNode; href?: string; danger?: boolean }) {
  const body = (
    <>
      <span className="text-[0.8125rem] font-medium text-muted-foreground">{label}</span>
      <span className={cn("text-[1.75rem] leading-tight font-semibold tracking-tight tabular-nums max-md:text-[1.375rem]", danger ? "text-danger-foreground" : "text-foreground")}>{value}</span>
      {note && <span className="text-[0.8125rem] text-muted-foreground">{note}</span>}
    </>
  );
  return (
    <li className="min-w-0">
      {href ? (
        <a className={cn(tileClass, "font-normal text-card-foreground no-underline transition-colors hover:border-border-strong hover:no-underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none")} href={href}>
          {body}
        </a>
      ) : (
        <div className={tileClass}>{body}</div>
      )}
    </li>
  );
}

/** A row of StatTiles (a list, so screen readers count them); columns on wide screens. */
export function StatTiles({ label, children, columns = 4 }: { label: string; children: ReactNode; columns?: 1 | 3 | 4 }) {
  return (
    <ul
      className={cn(
        "m-0 grid list-none grid-cols-2 gap-3 p-0 md:gap-4",
        columns === 4 && "lg:grid-cols-4",
        columns === 3 && "md:grid-cols-3",
        columns === 1 && "grid-cols-1 md:grid-cols-1",
      )}
      aria-label={label}
    >
      {children}
    </ul>
  );
}

export interface Attention {
  key: string;
  tone: "danger" | "warning" | "success" | "neutral";
  /** What is wrong, as a sentence ("billing-portal is not in use"). */
  title: ReactNode;
  /** Why, or what it means, in words. */
  detail?: ReactNode;
  /** The raw error behind it, if any: small, mono and wrapped under the sentence. */
  raw?: string;
  /** More under the sentence, on lines of its own (a list of what is affected). */
  more?: ReactNode;
  href?: string;
  action?: string;
}

const dot = { danger: "bg-destructive", warning: "bg-warning-foreground", success: "bg-success-foreground", neutral: "bg-muted-foreground" };

/** What needs someone's attention, one row each with a link to deal with it. */
export function AttentionList({ label, items }: { label: string; items: Attention[] }) {
  return (
    <ul className="m-0 list-none overflow-clip rounded-xl border bg-card p-0 shadow-panel" aria-label={label}>
      {items.map((x) => (
        <li key={x.key} className="flex items-start gap-3 border-b border-border-subtle px-4 py-3 text-sm last:border-b-0">
          <span className={cn("mt-1.5 size-2 shrink-0 rounded-full", dot[x.tone])} aria-hidden="true" />
          <div className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-3 gap-y-1">
            <strong className="font-semibold text-foreground">{x.title}</strong>
            {x.detail && <span className="text-muted-foreground">{x.detail}</span>}
            {x.raw && <span className="basis-full font-mono text-xs break-words whitespace-pre-wrap text-muted-foreground">{x.raw}</span>}
            {x.more && <div className="basis-full text-muted-foreground">{x.more}</div>}
          </div>
          {x.href && x.action && (
            <a href={x.href} className="shrink-0 font-semibold whitespace-nowrap no-underline hover:underline">
              {x.action}
            </a>
          )}
        </li>
      ))}
    </ul>
  );
}

/** A section heading between panels, with a muted note beside it ("2 directories"). */
export function OpsHeading({ id, title, note }: { id?: string; title: ReactNode; note?: ReactNode }) {
  return (
    <div className="mt-2 flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <h2 id={id} className="m-0 font-heading text-[0.9375rem] font-semibold text-foreground">
        {title}
      </h2>
      {note && <p className="m-0 text-[0.8125rem] text-muted-foreground">{note}</p>}
    </div>
  );
}

/** A small uppercase label over a block inside a panel ("Request body"). */
export function BlockLabel({ children }: { children: ReactNode }) {
  return <h3 className="m-0 text-xs font-semibold tracking-wider text-muted-foreground uppercase">{children}</h3>;
}

/** A block of machine text (a JSON body, YAML), left to right in any locale, scrolling rather than overflowing. */
export function CodeBlock({ children, label, className }: { children: ReactNode; label?: string; className?: string }) {
  return (
    <pre
      tabIndex={0}
      dir="ltr"
      aria-label={label}
      className={cn(
        "m-0 max-h-[40rem] w-full overflow-auto rounded-md border border-border-subtle bg-surface-sunken px-3.5 py-3 font-mono text-[0.8125rem] leading-relaxed whitespace-pre text-foreground outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50",
        className,
      )}
    >
      {children}
    </pre>
  );
}

/** Durations in the page's language: "15 min", "8 s", "3 d". */
export function useDuration() {
  const { t } = useUI();
  return (seconds: number) => {
    const d = durationParts(seconds);
    return t(`admin.ops.dur.${d.unit}`, { n: String(d.n) });
  };
}

// Names for user IDs, fetched once per page load and shared by every view.
const names = new Map<string, Promise<string | undefined>>();

function nameOf(api: OpsApi, id: string) {
  let p = names.get(id);
  if (!p) {
    p = api.userById(id).then(
      (u) => u?.email || u?.name || undefined,
      () => undefined,
    );
    names.set(id, p);
  }
  return p;
}

/** The emails (or names) of users by ID, as they arrive; a missing one stays undefined. */
export function useUserNames(ids: (string | undefined)[]): Record<string, string | undefined> {
  const api = useOps();
  const [got, setGot] = useState<Record<string, string | undefined>>({});
  const key = [...new Set(ids.filter((x): x is string => !!x))].sort().join(" ");
  useEffect(() => {
    let live = true;
    const want = key ? key.split(" ") : [];
    Promise.all(want.map(async (id) => [id, await nameOf(api, id)] as const)).then((pairs) => {
      if (live) setGot(Object.fromEntries(pairs));
    });
    return () => {
      live = false;
    };
  }, [key, api]);
  return got;
}

/** A link to a user, by email when known, else by ID (mono); a muted "—" for none. */
export function UserLink({ id, name }: { id?: string; name?: string }) {
  if (!id) return <Muted>—</Muted>;
  return (
    <a href={link("users", id)} className="inline-block max-w-full truncate align-bottom" title={name ? undefined : id}>
      {name ?? <span className="font-mono text-[0.8125rem]">{id}</span>}
    </a>
  );
}

/** A link at the end of a panel's heading ("Open the audit log"). */
export function PanelLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} className="text-[0.8125rem] font-semibold whitespace-nowrap no-underline hover:underline">
      {children}
    </a>
  );
}
