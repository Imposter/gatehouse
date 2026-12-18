import { useState, type ReactNode } from "react";
import { useUI } from "../App";
import { ApiError } from "../api";
import type { AuditEvent } from "./adminApi";
import { useOps, type Directory, type SCIMClient, type SCIMOverview } from "./api/ops";
import { useConsole, usePage } from "./context";
import {
  ActionError,
  Badge,
  BadgeList,
  Button,
  CopyField,
  DataTable,
  EmptyState,
  Facts,
  Icon,
  Muted,
  PageHeader,
  Panel,
  Pending,
  SourceBadge,
  useAsyncAction,
  useFormat,
  useLoad,
  useToast,
  WhenCell,
  type Column,
  type Fact,
  type Tone,
} from "./components";
import { link, linkWith } from "./route";
import { OpsHeading, PanelLink, StatTile, StatTiles, UserLink, useDuration, useUserNames } from "./pages/opsParts";

/** A SCIM client quiet for this long (seconds) is flagged. */
const staleAfter = 90 * 86400;
/** How many recently provisioned users the SCIM section lists. */
const recentShown = 5;

/** Directories: the LDAP directories and their syncs, and SCIM provisioning. Both are set in the config file. */
export function Directories() {
  const { t } = useUI();
  const f = useFormat();
  const ops = useOps();
  usePage({ title: t("admin.nav.directories") });
  const dirs = useLoad(() => ops.directories());
  // SCIM answers 404 when it's off: that's a state, not an error.
  const scim = useLoad<SCIMOverview | null>(() => ops.scim().catch((e) => (e instanceof ApiError && e.status === 404 ? null : Promise.reject(e))));
  return (
    <>
      <PageHeader
        title={t("admin.nav.directories")}
        subtitle={t("admin.ops.dir.subtitle")}
        actions={
          <span className="inline-flex items-center gap-1.5 text-[0.8125rem] text-muted-foreground">
            <Icon name="lock" size={14} />
            {t("admin.ops.dir.config_note")}
          </span>
        }
      />
      <section aria-labelledby="ops-ldap-h" className="flex min-w-0 flex-col gap-4">
        <OpsHeading id="ops-ldap-h" title={t("admin.ops.dir.ldap")} note={dirs.data ? f.count(dirs.data.length, "directories") : undefined} />
        {!dirs.data ? (
          <Pending err={dirs.err} onRetry={dirs.reload} />
        ) : dirs.data.length === 0 ? (
          <EmptyState title={t("admin.ops.dir.ldap_none")} body={t("admin.ops.dir.ldap_none_body")} />
        ) : (
          dirs.data.map((d) => <DirectoryCard key={d.id} d={d} onSynced={dirs.reload} />)
        )}
      </section>
      <section aria-labelledby="ops-scim-h" className="flex min-w-0 flex-col gap-4">
        <OpsHeading id="ops-scim-h" title={t("admin.ops.dir.scim")} note={t("admin.ops.dir.scim_note")} />
        {scim.data === undefined ? (
          <Pending err={scim.err} onRetry={scim.reload} />
        ) : scim.data === null ? (
          <EmptyState title={t("admin.ops.dir.scim_off")} body={t("admin.ops.dir.scim_off_body")} />
        ) : (
          <Scim s={scim.data} />
        )}
      </section>
    </>
  );
}

function syncBadge(d: Directory): { tone: Tone; label: string } {
  if (d.sync.running) return { tone: "info", label: "admin.ops.dir.running_badge" };
  if (d.sync.last_result === "ok") return { tone: "success", label: "admin.ops.dir.last_ok" };
  if (d.sync.last_result === "failed") return { tone: "danger", label: "admin.ops.dir.last_failed" };
  return { tone: "neutral", label: "admin.ops.dir.never" };
}

/** A card's facts side by side: a small label, the value, and a muted line under it. */
function CardFacts({ items }: { items: { label: ReactNode; value: ReactNode; sub?: ReactNode }[] }) {
  return (
    <dl className="m-0 grid grid-cols-2 gap-x-6 gap-y-3 border-t border-border-subtle pt-3.5 lg:grid-cols-4">
      {items.map((x, i) => (
        <div key={i} className="flex min-w-0 flex-col gap-0.5">
          <dt className="text-[0.8125rem] text-muted-foreground">{x.label}</dt>
          <dd className="m-0 min-w-0 text-sm text-foreground">{x.value === undefined || x.value === null || x.value === "" ? <Muted>—</Muted> : x.value}</dd>
          {x.sub && <dd className="m-0 text-[0.8125rem] text-muted-foreground">{x.sub}</dd>}
        </div>
      ))}
    </dl>
  );
}

/** One LDAP directory: its last sync, what it did, the schedule, and Sync now (operator). */
function DirectoryCard({ d, onSynced }: { d: Directory; onSynced: () => unknown }) {
  const { t } = useUI();
  const f = useFormat();
  const duration = useDuration();
  const { can } = useConsole();
  const ops = useOps();
  const act = useAsyncAction();
  const toast = useToast();
  const [syncErr, setSyncErr] = useState<string>();
  const n = f.number;
  const badge = syncBadge(d);
  const failed = d.sync.last_result === "failed";
  const hid = `dir-${d.id}`;
  const sync = () => {
    setSyncErr(undefined);
    return act.run(
      async () => {
        try {
          return await ops.syncDirectory(d.id);
        } catch (e) {
          // The two answers a sync can give besides success, said in the user's language.
          if (e instanceof ApiError && e.code === "running") setSyncErr(t("admin.ops.dir.err_running"));
          // A failed run is recorded on the directory: the reload shows it in the card.
          else if (!(e instanceof ApiError && e.code === "sync_failed")) throw e;
          await onSynced();
          return undefined;
        }
      },
      {
        then: (r) => {
          if (!r) return;
          toast(t("admin.ops.dir.synced_toast", { name: d.name || d.id, entries: n(r.entries), disabled: n(r.disabled), enabled: n(r.enabled) }));
          return onSynced();
        },
      },
    );
  };
  const last = d.sync.last;
  return (
    <article className="flex min-w-0 flex-col gap-3.5 rounded-xl border bg-card p-5 text-card-foreground shadow-panel max-md:p-4" aria-labelledby={hid}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-[1_1_16rem] flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 id={hid} className="m-0 font-heading text-[0.9375rem] font-semibold break-all text-foreground">
              {d.name || d.id}
            </h3>
            <Badge tone={badge.tone}>{t(badge.label)}</Badge>
            <SourceBadge source="config" />
          </div>
          <span className="font-mono text-[0.8125rem] break-all text-muted-foreground">{d.url}</span>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <a href={linkWith({ event: "directory_synced" }, "audit")} className="text-sm">
            {t("admin.ops.dir.history")}
          </a>
          {can("operator") && (
            <Button variant={failed ? "secondary" : "primary"} busy={act.busy || d.sync.running} onClick={sync}>
              {t(d.sync.running ? "admin.ops.dir.running_badge" : failed ? "admin.ops.dir.retry" : "admin.ops.dir.sync_now")}
            </Button>
          )}
        </div>
      </div>
      {failed && (
        <div className="flex items-start gap-2.5 rounded-xl border border-destructive/25 bg-danger px-3.5 py-3 text-danger-foreground" role="alert">
          <Icon name="alert" className="mt-0.5" />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <p className="m-0 font-medium">{t("admin.ops.dir.failed_at", { time: f.when(d.sync.last_run_at).short })}</p>
            {d.sync.last_error && <p className="m-0 font-mono text-xs break-words whitespace-pre-wrap opacity-90">{d.sync.last_error}</p>}
            <p className="m-0 text-sm">{t("admin.ops.dir.failed_help")}</p>
          </div>
        </div>
      )}
      {syncErr && (
        <div className="rounded-xl border border-destructive/25 bg-danger px-3.5 py-3 text-danger-foreground" role="alert">
          <p className="m-0 font-medium">{syncErr}</p>
        </div>
      )}
      <ActionError err={act.err} />
      <CardFacts
        items={[
          {
            label: t(failed ? "admin.ops.dir.last_attempt" : "admin.ops.dir.last_sync"),
            value: d.sync.last_run_at ? <WhenCell unix={d.sync.last_run_at} /> : t("admin.ops.dir.never_run"),
          },
          {
            label: t("admin.ops.dir.users"),
            value: <span className="tabular-nums">{n(d.users)}</span>,
            sub: last ? t("admin.ops.dir.last_counts", { entries: n(last.entries), users: n(last.users), disabled: n(last.disabled), enabled: n(last.enabled) }) : undefined,
          },
          { label: t("admin.ops.dir.groups"), value: d.mapped_groups.length ? <BadgeList values={d.mapped_groups} /> : <Muted>{t("admin.ops.none")}</Muted> },
          {
            label: t("admin.ops.dir.schedule"),
            value: d.sync_interval_seconds ? t("admin.ops.dir.every", { interval: duration(d.sync_interval_seconds) }) : t("admin.ops.dir.on_demand"),
            sub: d.sync_interval_seconds && d.sync.next_run_at ? t("admin.ops.dir.next_at", { time: f.when(d.sync.next_run_at).short }) : undefined,
          },
        ]}
      />
    </article>
  );
}

/** SCIM: the endpoint, what deleting does, each client, the users provisioned lately, and the attribute mapping. */
function Scim({ s }: { s: SCIMOverview }) {
  const { t } = useUI();
  const f = useFormat();
  const ops = useOps();
  const n = f.number;
  const plural = (key: string, x: number) => t(key, { n: String(x), count: n(x) });
  const users = s.clients.reduce((a, c) => a + c.users, 0);
  const disabled = s.clients.reduce((a, c) => a + c.disabled_users, 0);
  const groups = s.clients.reduce((a, c) => a + c.groups, 0);
  const lastActivity = Math.max(0, ...s.clients.map((c) => c.last_activity_at));
  const now = Math.floor(Date.now() / 1000);
  const attrs = Object.entries(s.attributes ?? {});
  // The latest accounts SCIM made, from the audit log (user_created by scim).
  const recent = useLoad(() =>
    ops
      .audit({ event: "user_created", limit: 100 })
      .then((r) => r.events.filter((e) => e.detail?.by === "scim").slice(0, recentShown))
      .catch(() => [] as AuditEvent[]),
  ).data;
  const names = useUserNames(recent?.map((e) => e.user_id) ?? []);
  const cols: Column<SCIMClient>[] = [
    { key: "id", header: t("admin.col.name"), cell: (c) => c.id, truncate: (c) => c.id },
    { key: "users", header: t("admin.stat.users"), cell: (c) => n(c.users), numeric: true },
    { key: "disabled", header: t("admin.ops.dir.disabled"), cell: (c) => n(c.disabled_users), numeric: true, hideOnPhone: true },
    { key: "groups", header: t("admin.stat.groups"), cell: (c) => n(c.groups), numeric: true },
    {
      key: "last_used",
      header: t("admin.col.last_used"),
      cell: (c) =>
        !c.last_activity_at ? (
          <Badge tone="neutral">{t("admin.ops.dir.never_used")}</Badge>
        ) : now - c.last_activity_at > staleAfter ? (
          <Badge tone="warning">{t("admin.ops.dir.stale")}</Badge>
        ) : (
          <WhenCell unix={c.last_activity_at} />
        ),
    },
  ];
  const recentCols: Column<AuditEvent>[] = [
    { key: "user", header: t("admin.col.user"), cell: (e) => (e.user_id ? <UserLink id={e.user_id} name={names[e.user_id]} /> : null), truncate: (e) => (e.user_id ? names[e.user_id] ?? e.user_id : undefined) },
    { key: "client", header: t("admin.ops.dir.scim_client"), cell: (e) => (typeof e.detail?.scim_client === "string" ? e.detail.scim_client : null), hideOnPhone: true },
    { key: "created", header: t("admin.ops.dir.provisioned"), cell: (e) => <WhenCell unix={e.ts} /> },
  ];
  const settings: Fact[] = [
    { label: t("admin.ops.dir.trust_email"), value: t(s.trust_email ? "admin.ops.yes" : "admin.ops.no") },
    { label: t("admin.ops.dir.local_passwords"), value: t(s.local_passwords ? "admin.ops.yes" : "admin.ops.no") },
    { label: t("admin.ops.dir.link_upstream"), value: s.link_upstream, mono: true, hidden: !s.link_upstream },
  ];
  return (
    <>
      <div className="grid grid-cols-1 items-stretch gap-4 md:grid-cols-2 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,1fr)]">
        <div className="md:col-span-2 lg:col-span-1">
          <Panel>
            <CopyField label={t("admin.ops.dir.endpoint")} value={s.endpoint} />
            <p className="m-0 flex flex-wrap items-center gap-x-2 gap-y-1 text-[0.8125rem] text-muted-foreground">
              <Badge tone={s.delete === "delete" ? "warning" : "neutral"}>{t(s.delete === "delete" ? "admin.ops.dir.delete_delete" : "admin.ops.dir.delete_disable")}</Badge>
              {t(s.delete === "delete" ? "admin.ops.dir.delete_delete_note" : "admin.ops.dir.delete_disable_note")}
            </p>
            <Facts items={settings} />
          </Panel>
        </div>
        <StatTiles label={t("admin.ops.dir.provisioned_users")} columns={1}>
          <StatTile label={t("admin.ops.dir.provisioned_users")} value={n(users)} note={plural("admin.ops.dash.disabled_count", disabled)} href={link("users")} />
        </StatTiles>
        <StatTiles label={t("admin.ops.dir.provisioned_groups")} columns={1}>
          <StatTile
            label={t("admin.ops.dir.provisioned_groups")}
            value={n(groups)}
            note={lastActivity ? t("admin.ops.dir.last_change", { time: f.when(lastActivity).short }) : t("admin.ops.dir.no_activity")}
          />
        </StatTiles>
      </div>
      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
        <Panel flush title={t("admin.ops.dir.clients")} note={t("admin.ops.dir.clients_note")}>
          <DataTable caption={t("admin.ops.dir.clients")} columns={cols} rows={s.clients} rowKey={(c) => c.id} empty={<div className="p-4"><EmptyState title={t("admin.ops.dir.no_clients")} /></div>} />
        </Panel>
        <Panel flush title={t("admin.ops.dir.recent")} actions={<PanelLink href={link("users")}>{t("admin.ops.dir.see_users")}</PanelLink>}>
          {!recent ? (
            <div className="px-4">
              <Pending err={undefined} />
            </div>
          ) : (
            <DataTable caption={t("admin.ops.dir.recent")} columns={recentCols} rows={recent} rowKey={(e) => String(e.id)} empty={<p className="m-0 px-4 py-3 text-sm text-muted-foreground">{t("admin.ops.dir.recent_none")}</p>} />
          )}
        </Panel>
      </div>
      <Panel title={t("admin.ops.dir.attributes")}>
        {attrs.length ? (
          <Facts items={attrs.map(([k, v]) => ({ label: <span className="font-mono text-[0.8125rem]">{k}</span>, value: v, mono: true }))} />
        ) : (
          <Muted>{t("admin.ops.dir.attributes_none")}</Muted>
        )}
      </Panel>
    </>
  );
}
