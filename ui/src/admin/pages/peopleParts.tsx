import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { Badge } from "../components";
import { usePeopleApi, type UserRow } from "../api/people";
import { link } from "../route";
import { userState, whenOf, type UserState } from "./peopleLogic";
import "./people.css";

// Small pieces the People pages share: a time in words, a user's name over their email,
// a user's status badge, the user picker, and filters that follow the hash.

export const nowUnix = () => Math.floor(Date.now() / 1000);

/** A time as the lists say it: "Today, 09:41", "3 days ago", a date, or "Never". */
export function When({ at, never }: { at?: number; never?: string }) {
  const { t, fmt, locale } = useUI();
  const w = whenOf(at, nowUnix());
  if (w.kind === "never" || !at) return <span className="gh-admin-muted">{never ?? t("admin.people.never")}</span>;
  const title = fmt.dateTime(at);
  let text: string;
  switch (w.kind) {
    case "today":
      text = t("admin.people.today_at", { time: fmt.time(at) });
      break;
    case "yesterday":
      text = t("admin.people.yesterday_at", { time: fmt.time(at) });
      break;
    case "tomorrow":
      text = t("admin.people.tomorrow_at", { time: fmt.time(at) });
      break;
    case "days_ago":
    case "in_days": {
      let rtf: Intl.RelativeTimeFormat;
      try {
        rtf = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
      } catch {
        rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
      }
      text = rtf.format(w.kind === "days_ago" ? -w.days : w.days, "day");
      break;
    }
    default:
      text = fmt.date(at);
  }
  return (
    <time dateTime={new Date(at * 1000).toISOString()} title={title}>
      {text}
    </time>
  );
}

/** A person: their name (or email, or ID) over their email, linked to their page when href is set. */
export function PersonCell({ id, name, email, href }: { id: string; name?: string; email?: string; href?: string }) {
  const main = name || email || id;
  const sub = name && email ? email : undefined;
  return (
    <span className="gh-admin-people-person">
      {href ? <a href={href}>{main}</a> : <span className="gh-admin-strong">{main}</span>}
      {sub && <span className="gh-admin-people-sub">{sub}</span>}
    </span>
  );
}

/** A user's status as a badge: disabled, locked, email unverified, or active. */
export function StateBadge({ state }: { state: UserState }) {
  const { t } = useUI();
  switch (state) {
    case "disabled":
      return <Badge tone="danger">{t("admin.users.disabled")}</Badge>;
    case "locked":
      return <Badge tone="warning">{t("admin.people.locked")}</Badge>;
    case "unverified":
      return <Badge tone="warning">{t("admin.people.email_unverified")}</Badge>;
    default:
      return <Badge tone="success">{t("admin.users.active")}</Badge>;
  }
}

export const stateOf = (u: Parameters<typeof userState>[0]) => userState(u, nowUnix());

/** An organization role's name: owner, admin and member are translated; custom roles are as configured. */
export function useOrgRole() {
  const { t } = useUI();
  return (r: string) => (r === "owner" || r === "admin" || r === "member" ? t(`org.role.${r}`) : r);
}

/** A sign-in provider's name: "local" is a password. */
export function useUpstreamName() {
  const { t } = useUI();
  return (id: string, names?: Map<string, string>) => (id === "local" ? t("admin.people.password") : (names?.get(id) ?? id));
}

/**
 * Picks a user by name or email: a search box whose suggestions come from the user list as
 * you type. value is the picked user's ID ("" until one is picked); an exact user ID typed
 * in is taken as it is.
 */
export function UserPicker({ label, onPick, exclude, hint }: { label: string; onPick: (id: string) => void; exclude?: Set<string>; hint?: ReactNode }) {
  const { t } = useUI();
  const api = usePeopleApi();
  const id = useId();
  const [text, setText] = useState("");
  const [hits, setHits] = useState<UserRow[]>([]);
  const seq = useRef(0);
  useEffect(() => {
    const s = text.trim();
    if (s.length < 2) {
      setHits([]);
      return;
    }
    const n = ++seq.current;
    const h = setTimeout(() => {
      api.usersPage({ q: s, limit: 10 }).then(
        (p) => n === seq.current && setHits(p.users.filter((u) => !exclude?.has(u.id))),
        () => {},
      );
    }, 250);
    return () => clearTimeout(h);
  }, [text]);
  const labelOf = (u: UserRow) => (u.name && u.email ? `${u.name} <${u.email}>` : u.email || u.name || u.id);
  const change = (v: string) => {
    setText(v);
    const hit = hits.find((u) => labelOf(u) === v || u.email === v || u.id === v);
    onPick(hit ? hit.id : v.trim());
  };
  return (
    <div className="gh-admin-field gh-admin-people-picker">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        className="gh-input"
        type="search"
        list={id + "-list"}
        value={text}
        placeholder={t("admin.people.pick_placeholder")}
        autoComplete="off"
        onChange={(e) => change(e.target.value)}
        aria-describedby={hint ? id + "-hint" : undefined}
      />
      <datalist id={id + "-list"}>
        {hits.map((u) => (
          <option key={u.id} value={labelOf(u)} />
        ))}
      </datalist>
      {hint && (
        <span id={id + "-hint"} className="gh-admin-hint">
          {hint}
        </span>
      )}
    </div>
  );
}

/** Replaces the hash's query without a new history entry (a list's filters as you type). */
export function replaceHash(hash: string) {
  if (window.location.hash !== hash) window.history.replaceState(null, "", hash);
}

/** link("users", id) — re-exported so the pages import one module. */
export const userHref = (id: string) => link("users", id);
