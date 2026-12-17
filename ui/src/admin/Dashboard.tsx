import { useUI } from "../App";
import { useOps, type Directory, type OpsStats } from "./api/ops";
import { useConsole, usePage } from "./context";
import { Badge, ButtonLink, DataTable, PageHeader, Panel, Pending, useLoad, type Column } from "./components";
import type { AuditEvent } from "./adminApi";
import { link, linkWith } from "./route";
import { AttentionList, EventBadge, StatTile, StatTiles, UserLink, useUserNames, useWhen, type Attention } from "./pages/opsParts";

/** An outbox waiting this long (seconds) counts as backed up. */
const backlogAge = 300;

interface DashData {
  stats: OpsStats;
  /** Locked accounts, when the users list could say. */
  locked?: number;
  directories: Directory[];
}

/** The dashboard: what needs attention, counts, the last 24 hours, queues, applications and recent activity. */
export function Dashboard() {
  const { t, locale } = useUI();
  const { session, can } = useConsole();
  const ops = useOps();
  usePage({ title: t("admin.nav.dashboard") });
  const { data, err, reload } = useLoad<DashData>(async () => {
    const [stats, locked, directories] = await Promise.all([
      ops.stats(),
      ops.userCount("locked").catch(() => undefined),
      ops.directories().catch(() => [] as Directory[]),
    ]);
    return { stats, locked, directories };
  });
  const when = useWhen();
  const users = useUserNames(data?.stats.recent_audit.map((e) => e.user_id) ?? []);
  const n = (x: number) => new Intl.NumberFormat(locale).format(x);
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
      detail: <span className="gh-admin-mono">{p.problem}</span>,
      href: link(`${p.kind}s`, p.name),
      action: t(`admin.ops.dash.fix_${p.kind}`),
    });
  }
  for (const w of s.webhooks) {
    if (w.failed > 0) {
      attention.push({
        key: `w-${w.id}`,
        tone: "warning",
        title: t("admin.ops.dash.webhook_failed", { id: w.id }),
        detail: t("admin.ops.dash.webhook_failed_detail", { n: n(w.failed), pending: n(w.pending) }),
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
        detail: t("admin.ops.dash.backlog_detail", { n: n(o.pending), age: when.duration(o.oldest_age_seconds) }),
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
        detail: d.sync.last_error ? <span className="gh-admin-mono">{d.sync.last_error}</span> : undefined,
        href: link("directories"),
        action: t("admin.ops.dash.see_directories"),
      });
    }
  }
  if (data.locked) {
    attention.push({
      key: "locked",
      tone: "warning",
      title: t("admin.ops.dash.locked", { n: n(data.locked) }),
      href: linkWith({ status: "locked" }, "users"),
      action: t("admin.ops.dash.see_locked"),
    });
  }

  const problemsOf = (kind: string) => s.problems.filter((p) => p.kind === kind).length;
  const apps = [
    { kind: "client", section: "clients", label: t("admin.stat.clients"), count: s.clients },
    { kind: "resource", section: "resources", label: t("admin.stat.resources"), count: s.resources },
    { kind: "role", section: "roles", label: t("admin.stat.roles"), count: s.roles },
  ];
  const appCols: Column<(typeof apps)[number]>[] = [
    { key: "kind", header: t("admin.col.kind"), cell: (a) => <a href={link(a.section)}>{a.label}</a> },
    { key: "count", header: t("admin.ops.col.count"), cell: (a) => n(a.count), width: "s" },
    {
      key: "problems",
      header: t("admin.col.problem"),
      width: "m",
      cell: (a) => {
        const p = problemsOf(a.kind);
        return p ? <Badge tone="danger">{t("admin.ops.dash.problems_n", { n: n(p) })}</Badge> : <span className="gh-admin-muted">{t("admin.ops.none")}</span>;
      },
    },
  ];
  const queueCols: Column<OpsStats["outboxes"][number]>[] = [
    { key: "queue", header: t("admin.col.queue"), cell: (o) => queueLabel(o.queue) },
    {
      key: "pending",
      header: t("admin.col.pending"),
      width: "s",
      cell: (o) => (o.pending > 0 && o.oldest_age_seconds >= backlogAge ? <Badge tone="warning">{n(o.pending)}</Badge> : n(o.pending)),
    },
    { key: "oldest", header: t("admin.col.oldest"), width: "s", cell: (o) => (o.pending ? when.duration(o.oldest_age_seconds) : "—") },
  ];
  const auditCols: Column<AuditEvent>[] = [
    { key: "time", header: t("admin.col.time"), cell: (e) => when.short(e.ts), width: "s" },
    { key: "event", header: t("admin.col.event"), cell: (e) => <EventBadge name={e.event} />, width: "m" },
    { key: "user", header: t("admin.col.user"), cell: (e) => <UserLink id={e.user_id} name={e.user_id ? users[e.user_id] : undefined} /> },
    { key: "client", header: t("admin.col.client"), cell: (e) => e.client_id ?? (typeof e.detail?.directory === "string" ? e.detail.directory : "—"), hideOnPhone: true },
  ];

  return (
    <>
      {header}
      {attention.length > 0 ? (
        <AttentionList label={t("admin.ops.dash.attention")} items={attention} />
      ) : (
        <AttentionList label={t("admin.ops.dash.attention")} items={[{ key: "ok", tone: "success", title: t("admin.ops.dash.all_clear") }]} />
      )}
      <StatTiles label={t("admin.ops.dash.counts")}>
        <StatTile label={t("admin.stat.users")} value={n(s.counts.users)} note={t("admin.ops.dash.disabled_n", { n: n(s.counts.disabled_users) })} href={link("users")} />
        <StatTile label={t("admin.stat.sessions")} value={n(s.counts.active_sessions)} note={t("admin.ops.dash.signed_in_now")} />
        <StatTile label={t("admin.stat.grants")} value={n(s.counts.active_grants)} note={t("admin.ops.dash.tokens_in_use")} href={link("grants")} />
        <StatTile label={t("admin.stat.organizations")} value={n(s.counts.organizations)} note={t("admin.ops.dash.groups_n", { n: n(s.counts.groups) })} href={link("organizations")} />
      </StatTiles>
      <StatTiles label={t("admin.ops.dash.last_24h")}>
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
      <div className="gh-admin-ops-pair">
        <Panel flush title={t("admin.ops.dash.queues")} note={t("admin.ops.dash.queues_note")}>
          <DataTable caption={t("admin.ops.dash.queues")} columns={queueCols} rows={s.outboxes} rowKey={(o) => o.queue} />
        </Panel>
        <Panel flush title={t("admin.ops.dash.applications")} actions={<a href={link("clients")}>{t("admin.ops.dash.manage")}</a>}>
          <DataTable caption={t("admin.ops.dash.applications")} columns={appCols} rows={apps} rowKey={(a) => a.kind} />
        </Panel>
      </div>
      <Panel flush title={t("admin.recent_audit")} actions={<a href={link("audit")}>{t("admin.ops.dash.open_audit")}</a>}>
        <DataTable
          caption={t("admin.recent_audit")}
          columns={auditCols}
          rows={s.recent_audit}
          rowKey={(e) => String(e.id)}
          rowHref={(e) => linkWith({ ev: String(e.id) }, "audit")}
        />
      </Panel>
    </>
  );
}
