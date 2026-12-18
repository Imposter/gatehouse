import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import { Badge, BadgeList, Hint, Icon, Muted, StatusBadge, useFormat, useLoad, type IconName } from "../components";
import { useConsole } from "../context";
import { usePeopleApi, type Upstream, type UserRow } from "../api/people";
import { amrMethods, resourceShort, userState, type AMRId, type UserState } from "./peopleLogic";

// Small pieces the People pages share: a person's name over their email, a user's status
// badge, the human names of sign-in providers, methods, organization roles, clients and
// resources, the user picker, and the layout bits (a form's buttons, a note, a banner).

export const nowUnix = () => Math.floor(Date.now() / 1000);

/** A person: their name (or email, or ID) over their email, linked to their page when href is set. */
export function PersonCell({ id, name, email, href }: { id: string; name?: string; email?: string; href?: string }) {
  const main = name || email || id;
  const sub = name && email ? email : undefined;
  return (
    <span className="flex min-w-0 flex-col leading-snug">
      {href ? (
        <a href={href} className="truncate font-semibold">
          {main}
        </a>
      ) : (
        <span className="truncate font-semibold">{main}</span>
      )}
      {sub && <span className="truncate text-[0.8125rem] font-normal text-muted-foreground">{sub}</span>}
    </span>
  );
}

/** Something over a muted second line, both one line (a client's name over its ID). */
export function TwoLine({ main, sub, mono }: { main: ReactNode; sub?: ReactNode; mono?: boolean }) {
  return (
    <span className="flex min-w-0 flex-col leading-snug">
      <span className="truncate">{main}</span>
      {sub && <span className={cn("truncate text-[0.8125rem] font-normal text-muted-foreground", mono && "font-mono text-xs")}>{sub}</span>}
    </span>
  );
}

/** A user's status as a badge: disabled, locked, email unverified, or active. */
export function StateBadge({ state }: { state: UserState }) {
  return <StatusBadge status={state} />;
}

export const stateOf = (u: Parameters<typeof userState>[0]) => userState(u, nowUnix());

/** An organization role's name: owner, admin and member are translated; custom roles are as configured. */
export function useOrgRole() {
  const { t } = useUI();
  return (r: string) => (r === "owner" || r === "admin" || r === "member" ? t(`org.role.${r}`) : r);
}

/** An organization's roles as pills (owner in the accent), wrapping sideways, three then +N. */
export function OrgRoles({ roles }: { roles: string[] }) {
  const orgRole = useOrgRole();
  return <BadgeList values={roles} label={orgRole} tone={(r) => (r === "owner" ? "primary" : "neutral")} />;
}

let upstreamsOnce: Promise<Upstream[]> | undefined;

/**
 * The realm's sign-in providers (the user list's answer carries them), loaded once per page
 * load and shared. given: a list already at hand (the user list's), used instead.
 */
export function useUpstreams(given?: Upstream[]): Upstream[] {
  const api = usePeopleApi();
  const [list, setList] = useState<Upstream[]>(given ?? []);
  useEffect(() => {
    if (given) return setList(given);
    upstreamsOnce ??= api.usersPage({ limit: 1 }).then(
      (p) => p.upstreams ?? [],
      () => ((upstreamsOnce = undefined), []),
    );
    let live = true;
    upstreamsOnce.then((u) => live && setList(u));
    return () => {
      live = false;
    };
  }, [given]);
  return list;
}

/** A sign-in provider's name: "local" is a password; others by the realm's names, else the ID. */
export function useUpstreamName(given?: Upstream[]) {
  const { t } = useUI();
  const list = useUpstreams(given);
  return (id: string) => (id === "local" || id === "" ? t("admin.people.password") : (list.find((u) => u.id === id)?.name ?? id));
}

/**
 * How a session was signed in (its AMR) as pills: "Password", "One-time code", "Passkey".
 * The raw AMR is in the title. omit leaves out a method the row already says ("fed"
 * beside the provider's name).
 */
export function AmrBadges({ amr, omit }: { amr?: string; omit?: AMRId }) {
  const { t } = useUI();
  const ids = amrMethods(amr).filter((m) => m !== omit);
  if (!ids.length) return null;
  return (
    <span className="flex flex-wrap gap-1" title={amr}>
      {ids.map((m) => (
        <Badge key={m}>{t(`admin.people.amr.${m}`)}</Badge>
      ))}
    </span>
  );
}

/** A client by name on one line, its ID in the title (the ID alone when it has no other name). */
export function ClientName({ id, name }: { id: string; name?: string }) {
  const shown = name && name !== id ? name : id;
  return (
    <span className={cn("block truncate whitespace-nowrap", shown === id && "font-mono text-[0.8125rem]")} title={id}>
      {shown}
    </span>
  );
}

/** A grant's resource: its host (and path) on one line, the URL in the title; "Any" when there is none. */
export function ResourceName({ url }: { url?: string }) {
  const { t } = useUI();
  if (!url) return <Muted>{t("admin.people.any")}</Muted>;
  return (
    <span className="block truncate whitespace-nowrap" title={url}>
      {resourceShort(url)}
    </span>
  );
}

/** Adding a member above a flush table: the picker, a role and Add on one row. */
export const addRow = "flex flex-wrap items-end gap-3 border-b border-border-subtle px-4 py-3.5";

/** A form's buttons, at the end of its column. */
export function FormActions({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap justify-end gap-2">{children}</div>;
}

/** A muted one-line note with an icon (fresh sign-in, audit). */
export function Note({ children, icon = "info" }: { children: ReactNode; icon?: IconName }) {
  return (
    <p className="m-0 flex items-start gap-2 text-sm text-muted-foreground">
      <Icon name={icon} size={16} className="mt-0.5 size-4 shrink-0" />
      <span className="min-w-0">{children}</span>
    </p>
  );
}

/** A state above a tab's panels (locked out, failed attempts), with an action at the end. */
export function Banner({ tone = "neutral", icon, children, action }: { tone?: "neutral" | "warning"; icon: IconName; children: ReactNode; action?: ReactNode }) {
  return (
    <div
      role="status"
      className={cn(
        "flex flex-wrap items-center gap-3 rounded-xl border px-4 py-3.5 text-sm",
        tone === "warning" ? "border-transparent bg-warning text-warning-foreground" : "bg-card text-card-foreground shadow-panel",
      )}
    >
      <Icon name={icon} className="shrink-0" />
      <div className="min-w-0 flex-1">{children}</div>
      {action}
    </div>
  );
}

/**
 * A small muted heading inside a panel ("Organizations", "Role assignments"). A level-3
 * heading by role, so admin.css's leftover panel h3 rule (other pages) doesn't restyle it.
 */
export function SubHead({ children }: { children: ReactNode }) {
  return (
    <div role="heading" aria-level={3} className="text-[0.8125rem] font-semibold text-muted-foreground">
      {children}
    </div>
  );
}

/**
 * Picks a user by name or email: a search box whose suggestions come from the user list as
 * you type. onPick gets the picked user's ID ("" until one is picked); an exact user ID typed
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
    <div className="flex min-w-0 flex-col gap-1.5">
      <Label htmlFor={id} className="text-sm leading-snug font-semibold">
        {label}
      </Label>
      <Input
        id={id}
        className="bg-input-background"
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
      {hint && <Hint id={id + "-hint"}>{hint}</Hint>}
    </div>
  );
}

/** Replaces the hash's query without a new history entry (a list's filters as you type). */
export function replaceHash(hash: string) {
  if (window.location.hash !== hash) window.history.replaceState(null, "", hash);
}

/**
 * A plural message with its number: plural("admin.people.passkeys_n", 2) is "2 passkeys"
 * ({count} is the number formatted for the language, {n} as it is).
 */
export function usePlural() {
  const { t } = useUI();
  const f = useFormat();
  return (key: string, n: number, vars?: Record<string, string>) => t(key, { ...vars, n: String(n), count: f.number(n) });
}

/** The realm's clients' names by ID (for grants and audit rows), empty until loaded. */
export function useClientNames(): Map<string, string> {
  const { api } = useConsole();
  const { data } = useLoad(() => api.clients().then((r) => new Map(r.clients.map((c) => [c.client_id, c.name ?? ""]))), []);
  return data ?? empty;
}
const empty = new Map<string, string>();

/** A grant's scopes as mono pills: three, then "+N", wrapping sideways with room for two a line at least. */
export function Scopes({ scopes }: { scopes: string[] }) {
  return (
    <span className="block min-w-44">
      <BadgeList values={scopes} mono />
    </span>
  );
}
