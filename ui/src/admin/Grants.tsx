import { useState } from "react";
import { useUI } from "../App";
import type { Grant } from "./adminApi";
import { useConsole, usePage } from "./context";
import { link } from "./route";
import { Badge, Button, ConfirmDialog, DataTable, EmptyState, FilterChips, ListToolbar, localPage, PageHeader, Pager, Panel, Pending, useList, type Column } from "./components";

/** Every grant (refresh tokens apps hold), newest first, with revoke. */
export function Grants() {
  const { t, fmt } = useUI();
  const { api, can } = useConsole();
  usePage({ title: t("admin.nav.grants") });
  const [revoking, setRevoking] = useState<Grant>();
  const list = useList({
    filters: { q: "", show: "active" },
    load: async ({ cursor, filters, limit }) => {
      const all = (await api.grants({ all: filters.show === "all" })).grants;
      const q = filters.q.trim().toLowerCase();
      const hits = q ? all.filter((g) => g.client_id.toLowerCase().includes(q) || g.user_id.toLowerCase().includes(q)) : all;
      return localPage(hits, cursor, limit);
    },
  });
  const cols: Column<Grant>[] = [
    { key: "client", header: t("admin.col.client"), cell: (g) => g.client_id, width: "m" },
    { key: "user", header: t("admin.col.user"), cell: (g) => <a href={link("users", g.user_id)}>{g.user_id}</a>, width: "m" },
    { key: "scopes", header: t("admin.col.scopes"), cell: (g) => g.scopes.join(" "), hideOnPhone: true },
    { key: "used", header: t("admin.col.last_used"), cell: (g) => fmt.date(g.last_used_at), width: "s" },
    {
      key: "status",
      header: t("admin.col.status"),
      width: "s",
      cell: (g) => (g.revoked_at ? <Badge tone="neutral">{t("admin.grants.revoked")}</Badge> : <Badge tone="success">{t("admin.users.active")}</Badge>),
    },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (g) =>
        can("operator") && !g.revoked_at ? (
          <Button small variant="danger" onClick={() => setRevoking(g)}>
            {t("admin.revoke")}
          </Button>
        ) : null,
    },
  ];
  return (
    <>
      <PageHeader title={t("admin.nav.grants")} subtitle={t("admin.grants.subtitle")} />
      <ListToolbar search={{ label: t("admin.grants.search"), value: list.filters.q, onChange: (q) => list.setFilters({ q }) }}>
        <FilterChips
          label={t("admin.col.status")}
          value={list.filters.show}
          onChange={(show) => list.setFilters({ show })}
          options={[
            { value: "active", label: t("admin.users.active") },
            { value: "all", label: t("admin.grants.all") },
          ]}
        />
      </ListToolbar>
      <Panel flush>
        {!list.ready ? (
          <Pending err={list.err} onRetry={list.reload} />
        ) : (
          <DataTable
            caption={t("admin.nav.grants")}
            columns={cols}
            rows={list.items}
            rowKey={(g) => g.id}
            empty={
              <EmptyState
                title={t("admin.grants.none")}
                action={
                  list.filters.q || list.filters.show !== "active" ? (
                    <Button onClick={() => list.setFilters({ q: "", show: "active" })}>{t("admin.list.clear_filters")}</Button>
                  ) : undefined
                }
              />
            }
          />
        )}
      </Panel>
      <Pager {...list.pager} />
      <ConfirmDialog
        open={!!revoking}
        onClose={() => setRevoking(undefined)}
        title={t("admin.grants.revoke_title", { client: revoking?.client_id ?? "" })}
        body={t("admin.grants.revoke_body")}
        confirmLabel={t("admin.revoke")}
        success={t("admin.grants.revoked_toast")}
        onConfirm={async () => {
          await api.revokeGrant(revoking!.id);
          await list.reload();
        }}
      />
    </>
  );
}
