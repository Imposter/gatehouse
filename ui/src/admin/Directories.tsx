import { useState } from "react";
import { useUI } from "../App";
import { ApiError } from "../api";
import { useOps, type Directory, type SCIMClient, type SCIMOverview } from "./api/ops";
import { useConsole, usePage } from "./context";
import { ActionError, Badge, Button, CopyField, DataTable, EmptyState, Facts, Icon, PageHeader, Panel, Pending, useAsyncAction, useLoad, useToast, type Column, type Fact } from "./components";
import { link, linkWith } from "./route";
import { OpsHeading, StatTile, StatTiles, useWhen } from "./pages/opsParts";

/** A SCIM client quiet for this long (seconds) is flagged. */
const staleAfter = 90 * 86400;

/** Directories: the LDAP directories and their syncs, and SCIM provisioning. Both are set in the config file. */
export function Directories() {
  const { t } = useUI();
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
          <span className="gh-admin-ops-note">
            <Icon name="lock" size={14} />
            {t("admin.ops.dir.config_note")}
          </span>
        }
      />
      <section aria-labelledby="ops-ldap-h" className="gh-admin-ops-settings-main">
        <OpsHeading id="ops-ldap-h" title={t("admin.ops.dir.ldap")} note={dirs.data ? t("admin.ops.dir.ldap_count", { n: String(dirs.data.length) }) : undefined} />
        {!dirs.data ? (
          <Pending err={dirs.err} onRetry={dirs.reload} />
        ) : dirs.data.length === 0 ? (
          <EmptyState title={t("admin.ops.dir.ldap_none")} body={t("admin.ops.dir.ldap_none_body")} />
        ) : (
          dirs.data.map((d) => <DirectoryCard key={d.id} d={d} onSynced={dirs.reload} />)
        )}
      </section>
      <section aria-labelledby="ops-scim-h" className="gh-admin-ops-settings-main">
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

function syncBadge(d: Directory): { tone: "success" | "danger" | "info" | "neutral"; label: string } {
  if (d.sync.running) return { tone: "info", label: "admin.ops.dir.running_badge" };
  if (d.sync.last_result === "ok") return { tone: "success", label: "admin.ops.dir.last_ok" };
  if (d.sync.last_result === "failed") return { tone: "danger", label: "admin.ops.dir.last_failed" };
  return { tone: "neutral", label: "admin.ops.dir.never" };
}

/** One LDAP directory: its last sync, what it did, the schedule, and Sync now (operator). */
function DirectoryCard({ d, onSynced }: { d: Directory; onSynced: () => unknown }) {
  const { t, locale } = useUI();
  const { can } = useConsole();
  const ops = useOps();
  const when = useWhen();
  const act = useAsyncAction();
  const toast = useToast();
  const [syncErr, setSyncErr] = useState<{ title: string }>();
  const n = (x: number) => new Intl.NumberFormat(locale).format(x);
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
          if (e instanceof ApiError && e.code === "running") setSyncErr({ title: t("admin.ops.dir.err_running") });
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
  const facts: Fact[] = [
    {
      label: t(failed ? "admin.ops.dir.last_attempt" : "admin.ops.dir.last_sync"),
      value: d.sync.last_run_at ? when.short(d.sync.last_run_at) : t("admin.ops.dir.never_run"),
    },
    { label: t("admin.ops.dir.users"), value: n(d.users) },
    {
      label: t("admin.ops.dir.last_run"),
      value: last ? t("admin.ops.dir.last_counts", { entries: n(last.entries), users: n(last.users), disabled: n(last.disabled), enabled: n(last.enabled) }) : "—",
    },
    { label: t("admin.ops.dir.groups"), value: d.mapped_groups.length ? d.mapped_groups.join(", ") : t("admin.ops.none") },
    {
      label: t("admin.ops.dir.schedule"),
      value: d.sync_interval_seconds
        ? [t("admin.ops.dir.every", { interval: when.duration(d.sync_interval_seconds) }), d.sync.next_run_at ? t("admin.ops.dir.next_at", { time: when.short(d.sync.next_run_at) }) : ""].filter(Boolean).join(" · ")
        : t("admin.ops.dir.on_demand"),
    },
  ];
  return (
    <article className="gh-admin-ops-card" aria-labelledby={hid}>
      <div className="gh-admin-ops-card-head">
        <h3 id={hid}>{d.name || d.id}</h3>
        <Badge tone={badge.tone}>{t(badge.label)}</Badge>
        <Badge tone="neutral">{t("admin.source.config")}</Badge>
        <span className="gh-admin-grow" />
        <a href={linkWith({ event: "directory_synced" }, "audit")}>{t("admin.ops.dir.history")}</a>
        {can("operator") && (
          <Button variant={failed ? "secondary" : "primary"} busy={act.busy || d.sync.running} onClick={sync}>
            {t(d.sync.running ? "admin.ops.dir.running_badge" : failed ? "admin.ops.dir.retry" : "admin.ops.dir.sync_now")}
          </Button>
        )}
      </div>
      <span className="gh-admin-mono gh-admin-muted">{d.url}</span>
      {failed && d.sync.last_error && (
        <div className="gh-admin-error" role="alert">
          <p>
            <strong>{t("admin.ops.dir.failed_at", { time: d.sync.last_run_at ? when.short(d.sync.last_run_at) : "—" })}</strong>
          </p>
          <p className="gh-admin-mono gh-admin-error-desc">{d.sync.last_error}</p>
          <p>{t("admin.ops.dir.failed_help")}</p>
        </div>
      )}
      {syncErr && (
        <div className="gh-admin-error" role="alert">
          <p>{syncErr.title}</p>
        </div>
      )}
      <ActionError err={act.err} />
      <Facts columns={3} items={facts} />
    </article>
  );
}

/** SCIM: the endpoint, what deleting does, and each client's provisioned users and groups. */
function Scim({ s }: { s: SCIMOverview }) {
  const { t, locale } = useUI();
  const when = useWhen();
  const n = (x: number) => new Intl.NumberFormat(locale).format(x);
  const users = s.clients.reduce((a, c) => a + c.users, 0);
  const disabled = s.clients.reduce((a, c) => a + c.disabled_users, 0);
  const groups = s.clients.reduce((a, c) => a + c.groups, 0);
  const lastActivity = Math.max(0, ...s.clients.map((c) => c.last_activity_at));
  const now = Math.floor(Date.now() / 1000);
  const attrs = Object.entries(s.attributes ?? {});
  const cols: Column<SCIMClient>[] = [
    { key: "id", header: t("admin.col.name"), cell: (c) => c.id },
    { key: "users", header: t("admin.stat.users"), cell: (c) => n(c.users), width: "s" },
    { key: "disabled", header: t("admin.ops.dir.disabled"), cell: (c) => n(c.disabled_users), width: "s", hideOnPhone: true },
    { key: "groups", header: t("admin.stat.groups"), cell: (c) => n(c.groups), width: "s" },
    {
      key: "last",
      header: t("admin.col.last_used"),
      width: "m",
      cell: (c) =>
        !c.last_activity_at ? (
          <Badge tone="neutral">{t("admin.ops.dir.never_used")}</Badge>
        ) : now - c.last_activity_at > staleAfter ? (
          <Badge tone="warning">{t("admin.ops.dir.stale")}</Badge>
        ) : (
          when.short(c.last_activity_at)
        ),
    },
  ];
  const settings: Fact[] = [
    { label: t("admin.ops.dir.trust_email"), value: t(s.trust_email ? "admin.ops.yes" : "admin.ops.no") },
    { label: t("admin.ops.dir.local_passwords"), value: t(s.local_passwords ? "admin.ops.yes" : "admin.ops.no") },
    { label: t("admin.ops.dir.link_upstream"), value: s.link_upstream, mono: true, hidden: !s.link_upstream },
  ];
  return (
    <>
      <div className="gh-admin-ops-pair gh-admin-ops-pair-wide">
        <Panel>
          <CopyField label={t("admin.ops.dir.endpoint")} value={s.endpoint} />
          <p className="gh-admin-ops-note">
            <Badge tone={s.delete === "delete" ? "warning" : "neutral"}>{t(s.delete === "delete" ? "admin.ops.dir.delete_delete" : "admin.ops.dir.delete_disable")}</Badge>
            {t(s.delete === "delete" ? "admin.ops.dir.delete_delete_note" : "admin.ops.dir.delete_disable_note")}
          </p>
          <Facts items={settings} />
        </Panel>
        <StatTiles label={t("admin.ops.dir.provisioned_users")}>
          <StatTile label={t("admin.ops.dir.provisioned_users")} value={n(users)} note={t("admin.ops.dash.disabled_n", { n: n(disabled) })} />
        </StatTiles>
        <StatTiles label={t("admin.ops.dir.provisioned_groups")}>
          <StatTile
            label={t("admin.ops.dir.provisioned_groups")}
            value={n(groups)}
            note={lastActivity ? t("admin.ops.dir.last_change", { time: when.short(lastActivity) }) : t("admin.ops.dir.no_activity")}
          />
        </StatTiles>
      </div>
      <div className="gh-admin-ops-pair">
        <Panel flush title={t("admin.ops.dir.clients")} note={t("admin.ops.dir.clients_note")}>
          <DataTable caption={t("admin.ops.dir.clients")} columns={cols} rows={s.clients} rowKey={(c) => c.id} empty={<EmptyState title={t("admin.ops.dir.no_clients")} />} />
        </Panel>
        <Panel title={t("admin.ops.dir.attributes")} actions={<a href={link("users")}>{t("admin.ops.dir.see_users")}</a>}>
          {attrs.length ? (
            <div className="gh-admin-ops-facts">
              <Facts items={attrs.map(([k, v]) => ({ label: k, value: v, mono: true }))} />
            </div>
          ) : (
            <p className="gh-admin-muted">{t("admin.ops.dir.attributes_none")}</p>
          )}
        </Panel>
      </div>
    </>
  );
}
