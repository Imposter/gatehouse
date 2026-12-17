import { useUI } from "../../App";
import type { ClientEntity } from "../api/apps";
import { useConsole, usePage } from "../context";
import { link, linkWith } from "../route";
import { Badge, Button, ButtonLink, DataTable, EmptyState, Icon, PageHeader, Pager, Panel, Pending, type Column } from "../components";
import { authMethodOf, clientKind, grantShorts } from "./appsForm";
import { byName, EntityToolbar, SourceCell, StatusCell, useApps, useCanEdit, useEntityList } from "./appsShared";

/** The route segment of a new entity's editor: "~" can't start a client ID, role name or URL. */
export const NEW = "~new";

/** Every client: the config file's (read-only) and the database's, with filters in the hash. */
export function Clients() {
  const { t, fmt } = useUI();
  const { session } = useConsole();
  const apps = useApps();
  const canEdit = useCanEdit();
  usePage({ title: t("admin.nav.clients"), crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.clients") }] });
  const { all, list, filters, setFilters, counts } = useEntityList("clients", apps.clients, (c: ClientEntity) => ({ id: c.client_id, name: c.name, source: c.source, problem: c.problem }));
  const cols: Column<ClientEntity>[] = [
    {
      key: "client",
      header: t("admin.col.client"),
      width: "l",
      cell: (c) => (
        <span className="gh-admin-apps-name">
          <span>{c.name || c.client_id}</span>
          <span className="gh-admin-mono">{c.client_id}</span>
        </span>
      ),
    },
    { key: "type", header: t("admin.apps.col.type"), width: "s", cell: (c) => <span className="gh-admin-apps-kind">{t(`admin.apps.kind.${clientKind(c.spec, c.has_secret)}`)}</span> },
    { key: "auth", header: t("admin.apps.col.auth"), hideOnPhone: true, cell: (c) => <span className="gh-admin-mono gh-admin-apps-nowrap">{authMethodOf(c.spec, c.has_secret)}</span> },
    {
      key: "grants",
      header: t("admin.apps.col.grant_types"),
      hideOnPhone: true,
      cell: (c) => (
        <span className="gh-admin-apps-grants">
          {grantShorts(c.spec).map((g) => (
            <Badge key={g}>{t(`admin.apps.grant_short.${g}`).startsWith("admin.") ? g : t(`admin.apps.grant_short.${g}`)}</Badge>
          ))}
        </span>
      ),
    },
    {
      key: "active",
      header: t("admin.apps.col.active_grants"),
      width: "xs",
      align: "end",
      cell: (c) => (c.active_grants ? <a href={linkWith({ client: c.client_id }, "grants")}>{c.active_grants}</a> : "0"),
    },
    {
      key: "source",
      header: t("admin.col.source"),
      width: "s",
      cell: (c) => <SourceCell source={c.source} />,
    },
    {
      key: "updated",
      header: t("admin.col.updated"),
      hideOnPhone: true,
      cell: (c) =>
        c.updated_at || c.created_at ? (
          <span>
            {fmt.date(c.updated_at || c.created_at || 0)} <span className="gh-admin-apps-by">· {byName(c.updated_by || c.created_by)}</span>
          </span>
        ) : (
          <span className="gh-admin-apps-by">—</span>
        ),
    },
    {
      key: "status",
      header: t("admin.col.status"),
      width: "s",
      cell: (c) => <StatusCell problem={c.problem} />,
    },
  ];
  const filtered = filters.q !== "" || filters.source !== "all";
  return (
    <>
      <PageHeader
        title={t("admin.nav.clients")}
        subtitle={t(session.runtime_config ? "admin.apps.runtime_on" : "admin.apps.runtime_off")}
        actions={
          canEdit && (
            <ButtonLink variant="primary" href={link("clients", NEW)}>
              {t("admin.apps.client.new")}
            </ButtonLink>
          )
        }
      />
      <EntityToolbar
        label={t("admin.apps.client.search")}
        placeholder={t("admin.apps.client.search_ph")}
        filters={filters}
        setFilters={setFilters}
        counts={counts}
        total={list.ready ? list.total : undefined}
        noun={t("admin.nav.clients")}
      />
      <Panel flush>
        {!list.ready || !all.data ? (
          <Pending err={all.err} onRetry={all.reload} />
        ) : (
          <DataTable
            caption={t("admin.nav.clients")}
            columns={cols}
            rows={list.items}
            rowKey={(c) => c.client_id}
            rowHref={(c) => link("clients", c.client_id)}
            empty={
              <EmptyState
                title={filtered ? t("admin.apps.none_match") : t("admin.apps.client.none")}
                action={
                  filtered ? (
                    <Button onClick={() => setFilters({ q: "", source: "all" })}>{t("admin.list.clear_filters")}</Button>
                  ) : canEdit ? (
                    <ButtonLink href={link("clients", NEW)}>{t("admin.apps.client.new")}</ButtonLink>
                  ) : undefined
                }
              />
            }
          />
        )}
      </Panel>
      <Pager {...list.pager} />
      {counts.config > 0 && (
        <p className="gh-admin-apps-note">
          <Icon name="lock" size={16} />
          <span>{t("admin.apps.client.config_list_note")}</span>
        </p>
      )}
    </>
  );
}
