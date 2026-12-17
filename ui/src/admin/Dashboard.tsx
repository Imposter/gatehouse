import { useUI } from "../App";
import { link, Panel, Pending, Table, useConsole, useLoad } from "./Console";
import { PageHeader } from "./components";
import { AuditTable } from "./Audit";

/** The dashboard: counts, the outboxes and webhooks, problems, and the latest audit events. */
export function Dashboard() {
  const { t } = useUI();
  const { api } = useConsole();
  const { data, err } = useLoad(() => api.stats());
  if (!data) return <Pending err={err} />;
  const tiles: [string, number, string?][] = [
    ["admin.stat.users", data.counts.users, link("users")],
    ["admin.stat.disabled_users", data.counts.disabled_users, link("users")],
    ["admin.stat.sessions", data.counts.active_sessions],
    ["admin.stat.grants", data.counts.active_grants],
    ["admin.stat.groups", data.counts.groups, link("groups")],
    ["admin.stat.organizations", data.counts.organizations, link("organizations")],
    ["admin.stat.clients", data.clients, link("clients")],
    ["admin.stat.resources", data.resources, link("resources")],
    ["admin.stat.roles", data.roles, link("roles")],
  ];
  return (
    <>
      <PageHeader title={t("admin.nav.dashboard")} />
      <div className="gh-admin-tiles">
        {tiles.map(([label, n, href]) => (
          <div key={label} className="gh-admin-tile">
            <div className="gh-admin-tile-value">{n}</div>
            <div className="gh-muted gh-small">{href ? <a href={href}>{t(label)}</a> : t(label)}</div>
          </div>
        ))}
      </div>
      {data.problems.length > 0 && (
        <Panel title={t("admin.problems")}>
          <p className="gh-muted">{t("admin.problems_body")}</p>
          <Table
            head={[t("admin.col.kind"), t("admin.col.name"), t("admin.col.problem")]}
            rows={data.problems.map((p) => [t(`admin.kind.${p.kind}`), p.name, <span className="gh-admin-mono">{p.problem}</span>])}
          />
        </Panel>
      )}
      <Panel title={t("admin.outboxes")}>
        <Table
          head={[t("admin.col.queue"), t("admin.col.pending"), t("admin.col.oldest")]}
          rows={data.outboxes.map((o) => [o.queue, String(o.pending), o.pending ? t("admin.seconds", { n: String(o.oldest_age_seconds) }) : "—"])}
        />
      </Panel>
      <Panel title={t("admin.nav.webhooks")}>
        <Table
          head={[t("admin.col.webhook"), t("admin.col.pending"), t("admin.col.failed")]}
          rows={data.webhooks.map((w) => [<a href={link("webhooks", w.id)}>{w.id}</a>, String(w.pending), String(w.failed)])}
        />
      </Panel>
      <Panel title={t("admin.recent_audit")} actions={<a href={link("audit")}>{t("admin.see_all")}</a>}>
        <AuditTable events={data.recent_audit} />
      </Panel>
    </>
  );
}
