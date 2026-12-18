import { useUI } from "../../App";
import type { ClientEntity } from "../api/apps";
import { usePage } from "../context";
import { link } from "../route";
import { BadgeList, Button, ButtonLink, DataTable, EmptyState, PageHeader, Pager, Panel, Pending, useFormat, WhenCell, type Column } from "../components";
import { authMethodOf, CLIENT_SECTIONS, clientKind, clientProblems, grantShorts } from "./appsForm";
import { AppsNote, byName, EntityToolbar, NameCell, PillRow, SourceCell, StatusCell, useApps, useCanEdit, useEntityList, useFileWrites, useProblemSummary, useWhereChangesGo } from "./appsShared";

/** The route segment of a new entity's editor: "~" can't start a client ID, role name or URL. */
export const NEW = "~new";

/** A grant type's short name for a pill ("Code", "Refresh"), or the raw value when it has none. */
export function useGrantShort() {
  const { t } = useUI();
  return (g: string) => {
    const key = `admin.apps.grant_short.${g}`;
    const s = t(key);
    return s === key ? g : s;
  };
}

/** Every client: the config file's (read-only) and the database's, with filters in the hash. */
export function Clients() {
  const { t } = useUI();
  const f = useFormat();
  const whereChangesGo = useWhereChangesGo();
  const fileWrites = useFileWrites();
  const apps = useApps();
  const canEdit = useCanEdit();
  const summary = useProblemSummary();
  const grantShort = useGrantShort();
  usePage({ title: t("admin.nav.clients"), crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.clients") }] });
  const { all, list, filters, setFilters, counts } = useEntityList("clients", apps.clients, (c: ClientEntity) => ({ id: c.client_id, name: c.name, source: c.source, problem: c.problem }));
  const cols: Column<ClientEntity>[] = [
    {
      key: "client",
      header: t("admin.col.client"),
      cell: (c) => <NameCell name={c.spec.name || c.name} id={c.client_id} />,
    },
    {
      key: "type",
      header: t("admin.apps.col.type"),
      nowrap: true,
      cell: (c) => {
        const kind = clientKind(c.spec, c.has_secret);
        return <span title={f.clientType(kind, "long")}>{f.clientType(kind)}</span>;
      },
    },
    {
      key: "auth",
      header: t("admin.apps.col.auth"),
      nowrap: true,
      hideOnPhone: true,
      cell: (c) => {
        const m = authMethodOf(c.spec, c.has_secret);
        return <span title={m}>{f.authMethod(m)}</span>;
      },
    },
    {
      key: "grants",
      header: t("admin.apps.col.grant_types"),
      hideOnPhone: true,
      cell: (c) => (
        <PillRow>
          <BadgeList values={grantShorts(c.spec)} label={grantShort} />
        </PillRow>
      ),
    },
    { key: "source", header: t("admin.col.source"), nowrap: true, cell: (c) => <SourceCell source={c.source} /> },
    {
      key: "updated",
      header: t("admin.col.updated"),
      hideOnPhone: true,
      cell: (c) => <WhenCell unix={c.updated_at || c.created_at} by={byName(c.updated_by || c.created_by) || undefined} />,
    },
    {
      key: "status",
      header: t("admin.col.status"),
      cell: (c) => <StatusCell problem={c.problem} summary={c.problem ? summary(c.problem, clientProblems(c.spec, { hasSecret: c.has_secret }), CLIENT_SECTIONS) : undefined} />,
    },
  ];
  const filtered = filters.q !== "" || filters.source !== "all";
  return (
    <>
      <PageHeader
        title={t("admin.nav.clients")}
        subtitle={t(whereChangesGo)}
        actions={
          canEdit && (
            <ButtonLink variant="primary" icon="plus" href={link("clients", NEW)}>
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
        noun="clients"
      />
      <Panel flush>
        {!list.ready || !all.data ? (
          <div className="px-4">
            <Pending err={all.err} onRetry={all.reload} />
          </div>
        ) : (
          <DataTable
            caption={t("admin.nav.clients")}
            columns={cols}
            rows={list.items}
            rowKey={(c) => c.client_id}
            rowHref={(c) => link("clients", c.client_id)}
            empty={
              <div className="p-4">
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
              </div>
            }
          />
        )}
      </Panel>
      <Pager {...list.pager} />
      {counts.config > 0 && !fileWrites && <AppsNote>{t("admin.apps.client.config_list_note")}</AppsNote>}
    </>
  );
}
