import type { ReactNode } from "react";
import { useUI } from "../App";
import { useOps, type Directory, type OpsInstances, type OpsStats } from "./api/ops";
import { useConsole, usePage } from "./context";
import { Badge, ButtonLink, DataTable, EventBadge, Muted, PageHeader, Panel, Pending, useFormat, useLoad, WhenCell, type Column } from "./components";
import type { AuditEvent, Instance, InstanceGroup } from "./adminApi";
import { hostList, shortHash } from "./format";
import { link, linkWith } from "./route";
import { AttentionList, PanelLink, StatTile, StatTiles, UserLink, useDuration, useUserNames, type Attention } from "./pages/opsParts";

/** An outbox waiting this long (seconds) counts as backed up. */
const backlogAge = 300;

interface DashData {
  stats: OpsStats;
  /** Locked accounts, when the users list could say. */
  locked?: number;
  directories: Directory[];
  /** The instances sharing the database, when the list could be read. */
  instances?: OpsInstances;
}

/** The dashboard: what needs attention, counts, the last 24 hours, queues, applications and recent activity. */
export function Dashboard() {
  const { t, locale } = useUI();
  const f = useFormat();
  const duration = useDuration();
  const { session, can } = useConsole();
  const ops = useOps();
  usePage({ title: t("admin.nav.dashboard") });
  const { data, err, reload } = useLoad<DashData>(async () => {
    const [stats, locked, directories, instances] = await Promise.all([
      ops.stats(),
      ops.userCount("locked").catch(() => undefined),
      ops.directories().catch(() => [] as Directory[]),
      ops.instances().catch(() => undefined),
    ]);
    return { stats, locked, directories, instances };
  });
  const users = useUserNames(data?.stats.recent_audit.map((e) => e.user_id) ?? []);
  const n = f.number;
  /** A plural message whose number is {count}: plural("admin.ops.dash.disabled_count", 3). */
  const plural = (key: string, x: number, vars: Record<string, string> = {}) => t(key, { ...vars, n: String(x), count: n(x) });
  const header = (
    <PageHeader
      title={t("admin.nav.dashboard")}
      subtitle={session.realm ? t("admin.ops.dash.subtitle", { realm: session.realm }) : t("admin.ops.dash.subtitle_plain")}
      actions={
        <>
          {can("operator") && <ButtonLink href={link("users")}>{t("admin.ops.dash.invite")}</ButtonLink>}
          {can("admin") && (
            <ButtonLink href={link("clients")} variant="primary">
              {t("admin.ops.dash.new_client")}
            </ButtonLink>
          )}
        </>
      }
    />
  );
  if (!data) {
    return (
      <>
        {header}
        <Pending err={err} onRetry={reload} />
      </>
    );
  }
  const s = data.stats;
  const queueLabel = (q: string) => {
    const k = `admin.ops.queue.${q}`;
    const v = t(k);
    return v === k ? q : v;
  };

  const attention: Attention[] = [];
  for (const p of s.problems) {
    attention.push({
      key: `p-${p.kind}-${p.name}`,
      tone: "danger",
      title: t("admin.ops.dash.not_in_use", { name: p.name }),
      detail: t("admin.ops.dash.left_out"),
      raw: p.problem,
      href: link(`${p.kind}s`, p.name),
      action: t(`admin.ops.dash.fix_${p.kind}`),
    });
  }
  for (const w of s.webhooks) {
    if (w.failed > 0) {
      attention.push({
        key: `w-${w.id}`,
        tone: "warning",
        title: plural("admin.ops.dash.webhook_failed_count", w.failed, { id: w.id }),
        detail: w.pending > 0 ? plural("admin.ops.dash.waiting_retry", w.pending) : undefined,
        href: linkWith({ status: "failed" }, "webhooks", w.id),
        action: t("admin.ops.dash.see_deliveries"),
      });
    }
  }
  for (const o of s.outboxes) {
    if (o.pending > 0 && o.oldest_age_seconds >= backlogAge) {
      attention.push({
        key: `o-${o.queue}`,
        tone: "warning",
        title: t("admin.ops.dash.backlog", { queue: queueLabel(o.queue) }),
        detail: plural("admin.ops.dash.backlog_waiting", o.pending, { age: duration(o.oldest_age_seconds) }),
        href: o.queue === "webhook" ? link("webhooks") : undefined,
        action: o.queue === "webhook" ? t("admin.ops.dash.see_webhooks") : undefined,
      });
    }
  }
  for (const d of data.directories) {
    if (d.sync.last_result === "failed") {
      attention.push({
        key: `d-${d.id}`,
        tone: "danger",
        title: t("admin.ops.dash.sync_failed", { name: d.name || d.id }),
        detail: t("admin.ops.dash.sync_failed_detail"),
        raw: d.sync.last_error,
        href: link("directories"),
        action: t("admin.ops.dash.see_directories"),
      });
    }
  }
  // Instances sharing the database that run different config files, or versions: which
  // runs what, on which hosts.
  const groups = (list: InstanceGroup[], label: (g: InstanceGroup) => ReactNode) => (
    <ul className="m-0 flex list-none flex-col gap-0.5 p-0">
      {list.map((g) => (
        <li key={g.value}>
          {label(g)} {plural("admin.ops.dash.on_hosts", g.instances, { hosts: hostList(g.hostnames, locale) })}
          {g.current && (
            <>
              {" "}
              <Badge>{t("admin.ops.dash.this_instance")}</Badge>
            </>
          )}
        </li>
      ))}
    </ul>
  );
  const inst = s.instances;
  if (inst.config_drift) {
    attention.push({
      key: "config-drift",
      tone: "warning",
      title: plural("admin.ops.dash.config_drift", inst.configs.length),
      detail: t("admin.ops.dash.config_drift_detail"),
      more: groups(inst.configs, (g) => (
            <code className="font-mono text-xs text-foreground" title={g.value}>
              {shortHash(g.value)}
            </code>
          )),
    });
  }
  if (inst.version_drift) {
    attention.push({
      key: "version-drift",
      tone: "warning",
      title: plural("admin.ops.dash.version_drift", inst.versions.length),
      detail: t("admin.ops.dash.version_drift_detail"),
      more: groups(inst.versions, (g) => (
            <code className="font-mono text-xs text-foreground">{g.value}</code>
          )),
    });
  }
  if (data.locked) {
    attention.push({
      key: "locked",
      tone: "warning",
      title: plural("admin.ops.dash.locked_count", data.locked),
      href: linkWith({ status: "locked" }, "users"),
      action: t("admin.ops.dash.see_locked"),
    });
  }
  if (attention.length === 0) attention.push({ key: "ok", tone: "success", title: t("admin.ops.dash.all_clear") });

  const problemsOf = (kind: string) => s.problems.filter((p) => p.kind === kind).length;
  const apps = [
    { kind: "client", section: "clients", label: t("admin.stat.clients"), count: s.clients },
    { kind: "resource", section: "resources", label: t("admin.stat.resources"), count: s.resources },
    { kind: "role", section: "roles", label: t("admin.stat.roles"), count: s.roles },
  ];
  const appCols: Column<(typeof apps)[number]>[] = [
    { key: "kind", header: t("admin.col.kind"), cell: (a) => <a href={link(a.section)}>{a.label}</a>, width: "l" },
    { key: "count", header: t("admin.ops.col.count"), cell: (a) => n(a.count), numeric: true },
    {
      key: "problems",
      header: t("admin.col.problem"),
      nowrap: true,
      cell: (a) => {
        const p = problemsOf(a.kind);
        return p ? <Badge tone="danger">{plural("admin.ops.dash.not_in_use_count", p)}</Badge> : <Muted>{t("admin.ops.none")}</Muted>;
      },
    },
  ];
  const queueCols: Column<OpsStats["outboxes"][number]>[] = [
    { key: "queue", header: t("admin.col.queue"), cell: (o) => queueLabel(o.queue), width: "l" },
    {
      key: "pending",
      header: t("admin.col.pending"),
      numeric: true,
      cell: (o) => (o.pending > 0 && o.oldest_age_seconds >= backlogAge ? <Badge tone="warning">{n(o.pending)}</Badge> : n(o.pending)),
    },
    { key: "oldest", header: t("admin.col.oldest"), numeric: true, cell: (o) => (o.pending ? duration(o.oldest_age_seconds) : null) },
  ];
  /** A value other than the one most instances run (the groups come most instances first). */
  const odd = (list: InstanceGroup[], v: string) => list.length > 1 && list[0].value !== v;
  const instanceCols: Column<Instance>[] = [
    {
      key: "host",
      header: t("admin.ops.col.host"),
      width: "l",
      cell: (i) => (
        <>
          {i.hostname || <Muted>—</Muted>}
          {i.current && (
            <>
              {" "}
              <Badge>{t("admin.ops.dash.this_instance")}</Badge>
            </>
          )}
        </>
      ),
    },
    {
      key: "version",
      header: t("admin.ops.col.version"),
      nowrap: true,
      cell: (i) => (odd(inst.versions, i.version) ? <Badge tone="warning" mono>{i.version}</Badge> : <Muted mono>{i.version}</Muted>),
    },
    {
      key: "config",
      header: t("admin.ops.col.config"),
      nowrap: true,
      cell: (i) => (
        <span title={i.config_hash}>
          {odd(inst.configs, i.config_hash) ? <Badge tone="warning" mono>{shortHash(i.config_hash)}</Badge> : <Muted mono>{shortHash(i.config_hash)}</Muted>}
        </span>
      ),
    },
    { key: "started", header: t("admin.col.started"), cell: (i) => <WhenCell unix={i.started_at} />, hideOnPhone: true },
    { key: "seen", header: t("admin.col.last_seen"), cell: (i) => <WhenCell unix={i.seen_at} /> },
  ];
  const auditCols: Column<AuditEvent>[] = [
    {
      key: "time",
      header: t("admin.col.time"),
      width: "s",
      cell: (e) => (
        <span className="font-normal text-muted-foreground">
          <WhenCell unix={e.ts} />
        </span>
      ),
    },
    { key: "event", header: t("admin.col.event"), cell: (e) => <EventBadge name={e.event} />, nowrap: true },
    { key: "user", header: t("admin.col.user"), cell: (e) => (e.user_id ? <UserLink id={e.user_id} name={users[e.user_id]} /> : null), truncate: (e) => (e.user_id ? users[e.user_id] ?? e.user_id : undefined) },
    {
      key: "client",
      header: t("admin.col.client"),
      cell: (e) => e.client_id ?? (typeof e.detail?.directory === "string" ? e.detail.directory : null),
      truncate: (e) => e.client_id,
      hideOnPhone: true,
    },
  ];

  return (
    <>
      {header}
      <AttentionList label={t("admin.ops.dash.attention")} items={attention} />
      <StatTiles label={t("admin.ops.dash.counts")}>
        <StatTile label={t("admin.stat.users")} value={n(s.counts.users)} note={plural("admin.ops.dash.disabled_count", s.counts.disabled_users)} href={link("users")} />
        <StatTile label={t("admin.stat.sessions")} value={n(s.counts.active_sessions)} note={t("admin.ops.dash.signed_in_now")} />
        <StatTile label={t("admin.stat.grants")} value={n(s.counts.active_grants)} note={t("admin.ops.dash.tokens_in_use")} href={link("grants")} />
        <StatTile label={t("admin.stat.organizations")} value={n(s.counts.organizations)} note={f.count(s.counts.groups, "groups")} href={link("organizations")} />
      </StatTiles>
      <StatTiles label={t("admin.ops.dash.last_24h")} columns={3}>
        <StatTile label={t("admin.ops.dash.logins_24h")} value={n(s.logins_24h)} note={t("admin.ops.dash.last_24h")} href={linkWith({ event: "login" }, "audit")} />
        <StatTile label={t("admin.ops.dash.active_users_24h")} value={n(s.active_users_24h)} note={t("admin.ops.dash.last_24h")} />
        <StatTile
          label={t("admin.ops.dash.failed_24h")}
          value={n(s.failed_logins_24h)}
          note={t("admin.ops.dash.last_24h")}
          danger={s.failed_logins_24h > 0}
          href={linkWith({ event: "login_failed" }, "audit")}
        />
      </StatTiles>
      <div className="grid grid-cols-1 items-start gap-4 md:grid-cols-2">
        <Panel flush title={t("admin.ops.dash.queues")} note={t("admin.ops.dash.queues_note")}>
          <DataTable caption={t("admin.ops.dash.queues")} columns={queueCols} rows={s.outboxes} rowKey={(o) => o.queue} />
        </Panel>
        <Panel flush title={t("admin.ops.dash.applications")} actions={<PanelLink href={link("clients")}>{t("admin.ops.dash.manage")}</PanelLink>}>
          <DataTable caption={t("admin.ops.dash.applications")} columns={appCols} rows={apps} rowKey={(a) => a.kind} />
        </Panel>
      </div>
      {data.instances && data.instances.instances.length > 1 && (
        <Panel flush title={t("admin.ops.dash.instances")} note={t("admin.ops.dash.instances_note")}>
          <DataTable caption={t("admin.ops.dash.instances")} columns={instanceCols} rows={data.instances.instances} rowKey={(i) => i.id} />
        </Panel>
      )}
      <Panel flush title={t("admin.recent_audit")} actions={<PanelLink href={link("audit")}>{t("admin.ops.dash.open_audit")}</PanelLink>}>
        <DataTable caption={t("admin.recent_audit")} columns={auditCols} rows={s.recent_audit} rowKey={(e) => String(e.id)} />
      </Panel>
    </>
  );
}
