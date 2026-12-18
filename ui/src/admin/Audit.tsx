import { useEffect, useId, useState, type FormEvent, type ReactNode } from "react";
import { useUI } from "../App";
import type { AuditEvent } from "./adminApi";
import { useOps } from "./api/ops";
import { useRoute, usePage } from "./context";
import { Button, ButtonLink, DataTable, EmptyState, Facts, PageHeader, Pager, Panel, Pending, SidePanel, Split, useList, useLoad, type Column, type Fact } from "./components";
import { eventLabel, groupEvents } from "./events";
import { anyAuditFilter, auditFiltersFrom, auditQuery, auditRange, noAuditFilters, type AuditFilters } from "./opsMath";
import { link, linkWith } from "./route";
import { EventBadge, UserLink, useUserNames, useWhen } from "./pages/opsParts";

const pageSize = 50;

/**
 * The audit log: filters in the hash query (#/audit?event=login_failed&since=2026-12-17),
 * server paging with `before`, and an event in a side panel (?ev=<event ID>, in the query so
 * opening one keeps the list where it is).
 */
export function Audit() {
  const { t, fmt } = useUI();
  const ops = useOps();
  const route = useRoute();
  usePage({ title: t("admin.nav.audit") });
  const filters = auditFiltersFrom(route.query);
  const fkey = JSON.stringify(filters);
  const list = useList<AuditEvent, AuditFilters>({
    filters,
    limit: pageSize,
    load: async ({ cursor, filters: f, limit }) => {
      const r = await ops.audit({
        event: f.event || undefined,
        user_id: f.user_id || undefined,
        client_id: f.client_id || undefined,
        ip: f.ip || undefined,
        ...auditRange(f),
        before: cursor ? Number(cursor) : undefined,
        limit,
      });
      return { items: r.events, next: r.next_before ? String(r.next_before) : undefined };
    },
  });
  // The hash is the source of the filters: a link or Back changes them here.
  useEffect(() => {
    if (JSON.stringify(list.filters) !== fkey) list.setFilters(filters);
  }, [fkey]);
  const names = useOptional(() => ops.auditEvents().then((r) => r.events.map((e) => e.name)));
  const when = useWhen();
  const users = useUserNames(list.items.map((e) => e.user_id));
  const ev = route.query.ev ?? route.id;
  const selectedId = ev && /^\d+$/.test(ev) ? Number(ev) : undefined;
  const q = auditQuery(filters);
  const close = () => (window.location.hash = linkWith(q, "audit"));

  const cols: Column<AuditEvent>[] = [
    { key: "time", header: t("admin.col.time"), cell: (e) => when.short(e.ts), width: "s" },
    { key: "event", header: t("admin.col.event"), cell: (e) => <EventBadge name={e.event} />, width: "m" },
    { key: "user", header: t("admin.col.user"), cell: (e) => <UserLink id={e.user_id} name={e.user_id ? users[e.user_id] : undefined} /> },
    { key: "client", header: t("admin.col.client"), cell: (e) => e.client_id ?? "—", width: "s" },
    { key: "ip", header: t("admin.ops.col.ip"), cell: (e) => (e.ip ? <span className="gh-admin-mono">{e.ip}</span> : "—"), width: "s", hideOnPhone: true },
  ];
  const sinceText = filters.since ? fmt.date(Math.floor(new Date(filters.since + "T00:00:00").getTime() / 1000)) : "";
  return (
    <>
      <PageHeader title={t("admin.nav.audit")} subtitle={t("admin.ops.audit.subtitle")} />
      <AuditFilterForm key={fkey} value={filters} events={names} onApply={(f) => (window.location.hash = linkWith(auditQuery(f), "audit"))} />
      <Split side={selectedId !== undefined ? <EventPanel key={selectedId} id={selectedId} fromPage={list.items.find((e) => e.id === selectedId)} query={q} onClose={close} /> : undefined}>
        <p className="gh-admin-ops-count" aria-live="polite">
          {sinceText ? t("admin.ops.audit.count_since", { date: sinceText }) : t("admin.ops.audit.count")}
        </p>
        <Panel flush>
          {!list.ready ? (
            <Pending err={list.err} onRetry={list.reload} />
          ) : (
            <DataTable
              caption={t("admin.nav.audit")}
              columns={cols}
              rows={list.items}
              rowKey={(e) => String(e.id)}
              rowHref={(e) => linkWith({ ...q, ev: String(e.id) }, "audit")}
              empty={
                <EmptyState
                  title={t("admin.ops.audit.none")}
                  body={anyAuditFilter(filters) ? t("admin.ops.audit.none_body") : undefined}
                  action={anyAuditFilter(filters) ? <ButtonLink href={link("audit")}>{t("admin.list.clear_filters")}</ButtonLink> : undefined}
                />
              }
            />
          )}
        </Panel>
        <Pager {...list.pager} />
      </Split>
    </>
  );
}

/** Loads something a view can do without (the event picker's names): undefined until, or if it fails. */
function useOptional<T>(load: () => Promise<T>): T | undefined {
  const { data } = useLoad(() => load().catch(() => undefined));
  return data ?? undefined;
}

/** The filter row. Edits are a draft until Apply; Clear empties the hash query. */
function AuditFilterForm({ value, events, onApply }: { value: AuditFilters; events?: string[]; onApply: (f: AuditFilters) => void }) {
  const { t } = useUI();
  const [draft, setDraft] = useState<AuditFilters>(value);
  const id = useId();
  const set = (k: keyof AuditFilters) => (v: string) => setDraft((d) => ({ ...d, [k]: v }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    onApply(draft);
  };
  // The current event stays choosable even when it isn't in the list (an older name).
  const names = events && value.event && !events.includes(value.event) ? [...events, value.event] : events;
  return (
    <form className="gh-admin-ops-filters" role="search" aria-label={t("admin.ops.audit.filters")} onSubmit={submit}>
      <div className="gh-admin-field">
        <label htmlFor={id + "-event"}>{t("admin.col.event")}</label>
        <select id={id + "-event"} className="gh-select" value={draft.event} onChange={(e) => set("event")(e.target.value)}>
          <option value="">{t("admin.ops.audit.all_events")}</option>
          {names
            ? groupEvents(names, t).map((g) => (
                <optgroup key={g.group} label={t(`admin.ops.event_group.${g.group}`)}>
                  {g.events.map((ev) => (
                    <option key={ev.name} value={ev.name}>
                      {ev.label}
                    </option>
                  ))}
                </optgroup>
              ))
            : value.event && <option value={value.event}>{eventLabel(value.event, t)}</option>}
        </select>
      </div>
      <TextFilter id={id + "-user"} label={t("admin.col.user")} value={draft.user_id} onChange={set("user_id")} placeholder={t("admin.ops.audit.user_placeholder")} />
      <TextFilter id={id + "-client"} label={t("admin.col.client")} value={draft.client_id} onChange={set("client_id")} placeholder="client_id" />
      <TextFilter id={id + "-ip"} label={t("admin.ops.col.ip")} value={draft.ip} onChange={set("ip")} placeholder="203.0.113.24" />
      <TextFilter id={id + "-since"} type="date" label={t("admin.ops.audit.since")} value={draft.since} onChange={set("since")} />
      <TextFilter id={id + "-until"} type="date" label={t("admin.ops.audit.until")} value={draft.until} onChange={set("until")} />
      <div className="gh-admin-ops-filters-buttons">
        <Button type="submit" variant="primary">
          {t("admin.ops.audit.apply")}
        </Button>
        <Button
          variant="ghost"
          onClick={() => {
            setDraft(noAuditFilters);
            onApply(noAuditFilters);
          }}
        >
          {t("admin.ops.audit.clear")}
        </Button>
      </div>
    </form>
  );
}

/** A labelled input for one filter (text or a date, which Field doesn't offer). */
function TextFilter({ id, label, value, onChange, placeholder, type = "text" }: { id: string; label: string; value: string; onChange: (v: string) => void; placeholder?: string; type?: "text" | "date" }) {
  return (
    <div className="gh-admin-field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        className={type === "text" ? "gh-input" : "gh-input gh-admin-ops-date"}
        type={type}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        autoComplete="off"
        spellCheck={false}
      />
    </div>
  );
}

/** A detail value as text: strings as they are, lists joined, anything else as JSON. */
function detailValue(v: unknown): ReactNode {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "string" || typeof v === "number") return String(v);
  if (typeof v === "boolean") return v ? "true" : "false";
  if (Array.isArray(v) && v.every((x) => typeof x === "string" || typeof x === "number")) return v.join(", ");
  return <span className="gh-admin-mono">{JSON.stringify(v)}</span>;
}

/** Who made a change, from the detail's "by": the admin token, or a console user. */
function Actor({ by, name }: { by: string; name?: string }) {
  const { t } = useUI();
  if (by === "admin") return <>{t("admin.ops.audit.by_token")}</>;
  const m = /^admin:(.+)$/.exec(by);
  return m ? <UserLink id={m[1]} name={name} /> : <>{by}</>;
}

/** One event in full: what, who, from where, and its own detail fields. */
function EventPanel({ id, fromPage, query, onClose }: { id: number; fromPage?: AuditEvent; query: Record<string, string | undefined>; onClose: () => void }) {
  const { t, fmt } = useUI();
  const ops = useOps();
  // A deep link to an event on another page: fetch just that one.
  const { data, err } = useLoad(async () => fromPage ?? (await ops.audit({ before: id + 1, limit: 1 })).events.find((e) => e.id === id) ?? null, [id]);
  const ev = data ?? undefined;
  const by = typeof ev?.detail?.by === "string" ? ev.detail.by : undefined;
  const byUser = by?.startsWith("admin:") ? by.slice(6) : undefined;
  const users = useUserNames([ev?.user_id, byUser]);
  if (!ev) {
    return (
      <SidePanel title={t("admin.ops.audit.event")} onClose={onClose}>
        {data === null ? <EmptyState title={t("admin.ops.audit.gone")} /> : <Pending err={err} />}
      </SidePanel>
    );
  }
  const facts: Fact[] = [
    { label: t("admin.col.time"), value: fmt.dateTime(ev.ts) },
    { label: t("admin.col.user"), value: <UserLink id={ev.user_id} name={ev.user_id ? users[ev.user_id] : undefined} />, hidden: !ev.user_id },
    { label: t("admin.ops.audit.actor"), value: by ? <Actor by={by} name={byUser ? users[byUser] : undefined} /> : null, hidden: !by },
    { label: t("admin.col.client"), value: ev.client_id ? <a href={link("clients", ev.client_id)}>{ev.client_id}</a> : null, hidden: !ev.client_id },
    { label: t("admin.col.resource"), value: ev.resource, mono: true, hidden: !ev.resource },
    { label: t("admin.ops.audit.grant"), value: ev.grant_id ? <a href={link("grants", ev.grant_id)}>{ev.grant_id}</a> : null, mono: true, hidden: !ev.grant_id },
    { label: t("admin.ops.col.ip"), value: ev.ip, mono: true, hidden: !ev.ip },
    { label: t("admin.ops.audit.event_id"), value: String(ev.id), mono: true },
  ];
  const detail = Object.entries(ev.detail ?? {}).filter(([k]) => k !== "by");
  return (
    <SidePanel title={eventLabel(ev.event, t)} onClose={onClose}>
      <code className="gh-admin-muted">{ev.event}</code>
      <Facts items={facts} />
      {detail.length > 0 && (
        <>
          <h3 className="gh-admin-ops-label">{t("admin.col.detail")}</h3>
          <div className="gh-admin-ops-detail">
            <Facts items={detail.map(([k, v]) => ({ label: k, value: detailValue(v) }))} />
          </div>
        </>
      )}
      {ev.user_id && (
        <div className="gh-admin-ops-actions">
          <ButtonLink small href={link("users", ev.user_id)}>
            {t("admin.ops.audit.open_user")}
          </ButtonLink>
          <a href={linkWith({ ...query, user_id: ev.user_id }, "audit")}>{t("admin.ops.audit.user_events")}</a>
        </div>
      )}
    </SidePanel>
  );
}
