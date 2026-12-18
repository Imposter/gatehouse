import { useEffect, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { useOps, type OpsApi } from "../api/ops";
import { Badge } from "../components";
import { eventLabel, eventTone } from "../events";
import { durationParts, sameDay } from "../opsMath";
import { link } from "../route";
import "./ops.css";

// Pieces the Operations pages share: stat tiles, the "needs attention" list, times and
// durations, event badges and user names in place of IDs.

/** A tile: a label, a big number and a note under it; a link when href is given. */
export function StatTile({ label, value, note, href, danger }: { label: string; value: ReactNode; note?: ReactNode; href?: string; danger?: boolean }) {
  const cls = danger ? "gh-admin-ops-stat gh-admin-ops-stat-danger" : "gh-admin-ops-stat";
  const body = (
    <>
      <span className="gh-admin-ops-stat-label">{label}</span>
      <span className="gh-admin-ops-stat-value">{value}</span>
      {note && <span className="gh-admin-ops-stat-note">{note}</span>}
    </>
  );
  return <li className="gh-admin-ops-statitem">{href ? <a className={cls} href={href}>{body}</a> : <div className={cls}>{body}</div>}</li>;
}

/** A row of StatTiles (a list, so screen readers count them). */
export function StatTiles({ label, children }: { label: string; children: ReactNode }) {
  return (
    <ul className="gh-admin-ops-stats" aria-label={label}>
      {children}
    </ul>
  );
}

export interface Attention {
  key: string;
  tone: "danger" | "warning" | "success" | "neutral";
  title: ReactNode;
  detail?: ReactNode;
  href?: string;
  action?: string;
}

/** What needs someone's attention, one row each with a link to deal with it. */
export function AttentionList({ label, items }: { label: string; items: Attention[] }) {
  return (
    <ul className="gh-admin-ops-attention" aria-label={label}>
      {items.map((x) => (
        <li key={x.key}>
          <span className={`gh-admin-ops-dot gh-admin-ops-dot-${x.tone}`} aria-hidden="true" />
          <strong>{x.title}</strong>
          {x.detail && <span className="gh-admin-muted">{x.detail}</span>}
          {x.href && x.action && <a href={x.href}>{x.action}</a>}
        </li>
      ))}
    </ul>
  );
}

/** Formats times the way the Operations pages show them. */
export function useWhen() {
  const { t, fmt } = useUI();
  const now = Math.floor(Date.now() / 1000);
  return {
    /** Today: the time; another day: date and time; none: "—". */
    short: (ts?: number) => (!ts ? "—" : sameDay(ts, now) ? fmt.time(ts) : fmt.dateTime(ts)),
    full: (ts?: number) => (ts ? fmt.dateTime(ts) : "—"),
    /** "15 min", "8 s", "3 d". */
    duration: (seconds: number) => {
      const d = durationParts(seconds);
      return t(`admin.ops.dur.${d.unit}`, { n: String(d.n) });
    },
  };
}

/** An audit event's human label as a badge. */
export function EventBadge({ name }: { name: string }) {
  const { t } = useUI();
  return (
    <Badge tone={eventTone(name)} title={name}>
      {eventLabel(name, t)}
    </Badge>
  );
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

/** A link to a user, by email when known, else by ID (mono). */
export function UserLink({ id, name }: { id?: string; name?: string }) {
  if (!id) return <span className="gh-admin-muted">—</span>;
  return <a href={link("users", id)}>{name ?? <span className="gh-admin-mono">{id}</span>}</a>;
}

/** A section heading between panels, with a muted note. */
export function OpsHeading({ id, title, note }: { id?: string; title: ReactNode; note?: ReactNode }) {
  return (
    <div className="gh-admin-ops-heading">
      <h2 id={id}>{title}</h2>
      {note && <p>{note}</p>}
    </div>
  );
}
