import { useEffect, useMemo, useState } from "react";
import { useUI } from "../App";
import { usePeopleApi, type GrantRow } from "./api/people";
import { useConsole, useRoute, usePage } from "./context";
import { link, linkWith } from "./route";
import {
  Badge,
  Button,
  ConfirmDialog,
  DataTable,
  EmptyState,
  ListToolbar,
  localPage,
  PageHeader,
  Pager,
  Panel,
  Pending,
  Select,
  Toggle,
  useList,
  useLoad,
  type Column,
} from "./components";
import { grantFiltersFrom, grantFiltersQuery, grantMatches, type GrantFilters } from "./pages/peopleLogic";
import { PersonCell, replaceHash, When } from "./pages/peopleParts";
import { Scopes } from "./UserTabs";

const revokedReasons = ["revoked_by_admin", "revoked_by_user", "user_disabled", "password_changed", "password_reset", "refresh_reuse", "code_reuse", "policy"];

/** Every grant (consent and the refresh tokens apps hold), filtered by user and client, with revoke. */
export function Grants() {
  const { t, fmt, locale } = useUI();
  const { api: admin, can } = useConsole();
  const api = usePeopleApi();
  const route = useRoute();
  usePage({ title: t("admin.nav.grants") });
  const initial = useMemo(() => grantFiltersFrom(route.query), []);
  const [text, setText] = useState(initial.q);
  const [revoking, setRevoking] = useState<GrantRow>();
  const [counts, setCounts] = useState<{ all: number; revoked: number }>();
  const only = route.id;
  const clients = useLoad(() => admin.clients().then((r) => r.clients), []);
  const list = useList<GrantRow, GrantFilters>({
    filters: initial,
    deps: [only],
    load: async ({ cursor, filters, limit }) => {
      // "#/grants/<id>" (linked from the audit log and elsewhere) shows that one grant, revoked or not.
      const all = (await api.grants({ user_id: filters.user || undefined, client_id: filters.client || undefined, all: filters.revoked || !!only })).grants;
      const hits = all.filter((g) => (only ? g.id === only : grantMatches(g, filters.q)));
      setCounts({ all: hits.length, revoked: hits.filter((g) => !g.active).length });
      return localPage(hits, cursor, limit);
    },
  });
  const f = list.filters;
  useEffect(() => {
    replaceHash(linkWith(grantFiltersQuery(f), "grants", only));
  }, [f.q, f.client, f.user, f.revoked, only]);
  const fromHash = JSON.stringify(grantFiltersFrom(route.query));
  useEffect(() => {
    const h = grantFiltersFrom(route.query);
    if (JSON.stringify(h) !== JSON.stringify(f)) {
      setText(h.q);
      list.setFilters(h);
    }
  }, [fromHash]);
  useEffect(() => {
    if (text.trim() === f.q) return;
    const h = setTimeout(() => list.setFilters({ q: text.trim() }), 200);
    return () => clearTimeout(h);
  }, [text]);
  const n = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  const reason = (r?: string) => (r && revokedReasons.includes(r) ? t(`admin.people.reason.${r}`) : r);
  const status = (g: GrantRow) => {
    if (g.revoked_at)
      return (
        <span className="gh-admin-people-person">
          <Badge tone="neutral">{t("admin.grants.revoked")}</Badge>
          {g.revoked_reason && <span className="gh-admin-people-sub">{reason(g.revoked_reason)}</span>}
        </span>
      );
    if (!g.active) return <Badge tone="neutral">{t("admin.people.expired")}</Badge>;
    return <Badge tone="success">{t("admin.users.active")}</Badge>;
  };
  const cols: Column<GrantRow>[] = [
    { key: "user", header: t("admin.col.user"), cell: (g) => <PersonCell id={g.user_id} name={g.user_name} email={g.user_email} href={link("users", g.user_id, "grants")} />, width: "m" },
    { key: "client", header: t("admin.col.client"), cell: (g) => (g.client_name && g.client_name !== g.client_id ? <span className="gh-admin-people-person gh-admin-people-nowrap"><span>{g.client_name}</span><span className="gh-admin-people-sub gh-admin-mono">{g.client_id}</span></span> : <span className="gh-admin-mono gh-admin-people-nowrap">{g.client_id}</span>) },
    { key: "res", header: t("admin.col.resource"), cell: (g) => g.resource ? <span className="gh-admin-people-nowrap">{g.resource}</span> : <span className="gh-admin-muted">{t("admin.people.any")}</span>, hideOnPhone: true },
    { key: "scopes", header: t("admin.col.scopes"), cell: (g) => <Scopes scopes={g.scopes} />, width: "m", hideOnPhone: true },
    { key: "used", header: t("admin.col.last_used"), cell: (g) => <span className="gh-admin-people-nowrap"><When at={g.last_used_at} /></span> },
    { key: "exp", header: t("admin.col.expires"), cell: (g) => <span className="gh-admin-people-nowrap">{fmt.date(g.expires_at)}</span>, hideOnPhone: true },
    { key: "status", header: t("admin.col.status"), cell: status, width: "s" },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "xs",
      cell: (g) =>
        can("operator") && g.active ? (
          <Button small variant="danger" aria-label={t("admin.people.revoke_grant_named", { client: g.client_id, name: g.user_name || g.user_email || g.user_id })} onClick={() => setRevoking(g)}>
            {t("admin.revoke")}
          </Button>
        ) : null,
    },
  ];
  const filtered = !!(f.q || f.client || f.user || f.revoked);
  const clear = () => {
    setText("");
    list.setFilters({ q: "", client: "", user: "", revoked: false });
  };
  const clientOptions = [
    { value: "", label: t("admin.people.client_all") },
    ...(clients.data ?? []).map((c) => ({ value: c.client_id, label: c.name && c.name !== c.client_id ? `${c.name} (${c.client_id})` : c.client_id })),
    ...(f.client && !(clients.data ?? []).some((c) => c.client_id === f.client) ? [{ value: f.client, label: f.client }] : []),
  ];
  const countText = counts
    ? f.revoked
      ? t("admin.people.grants_count_revoked", { n: n.format(counts.all), revoked: n.format(counts.revoked) })
      : t("admin.people.grants_count", { n: n.format(counts.all) })
    : undefined;
  return (
    <>
      <PageHeader title={t("admin.nav.grants")} subtitle={t("admin.people.grants_subtitle")} />
      <ListToolbar search={{ label: t("admin.people.grants_search"), placeholder: t("admin.people.grants_search_placeholder"), value: text, onChange: setText, onSubmit: () => list.setFilters({ q: text.trim() }) }} count={countText}>
        <div className="gh-admin-people-toolbar-select">
          <Select label={t("admin.col.client")} hideLabel value={f.client} onChange={(client) => list.setFilters({ client })} options={clientOptions} />
        </div>
        <div className="gh-admin-people-toolbar-toggle">
          <Toggle label={t("admin.grants.all")} checked={f.revoked} onChange={(revoked) => list.setFilters({ revoked })} />
        </div>
      </ListToolbar>
      {only && (
        <p className="gh-admin-people-filtered">
          <span>{t("admin.people.grant_one", { id: only })}</span>
          <a href={linkWith(grantFiltersQuery(f), "grants")}>{t("admin.people.grant_show_all")}</a>
        </p>
      )}
      {f.user && (
        <p className="gh-admin-people-filtered">
          <span>{t("admin.people.grants_for_user", { id: f.user })}</span>
          <a href={link("users", f.user)}>{t("admin.people.open_user")}</a>
          <Button small variant="ghost" onClick={() => list.setFilters({ user: "" })}>
            {t("admin.people.show_all_users")}
          </Button>
        </p>
      )}
      <Panel flush>
        {!list.ready ? (
          <Pending err={list.err} onRetry={list.reload} />
        ) : (
          <DataTable
            caption={t("admin.nav.grants")}
            columns={cols}
            rows={list.items}
            rowKey={(g) => g.id}
            empty={<EmptyState title={t("admin.grants.none")} action={filtered ? <Button onClick={clear}>{t("admin.list.clear_filters")}</Button> : undefined} />}
          />
        )}
      </Panel>
      <Pager {...list.pager} />
      <ConfirmDialog
        open={!!revoking}
        onClose={() => setRevoking(undefined)}
        title={t("admin.people.revoke_grant_title", { client: revoking?.client_name || revoking?.client_id || "", name: revoking?.user_name || revoking?.user_email || revoking?.user_id || "" })}
        body={t("admin.grants.revoke_body")}
        consequences={[t("admin.people.revoke_grant_scopes", { scopes: revoking?.scopes.join(" ") ?? "" }), t("admin.people.audited_as", { event: "grant_revoked" })]}
        confirmLabel={t("admin.revoke")}
        success={t("admin.grants.revoked_toast")}
        onConfirm={async () => {
          await admin.revokeGrant(revoking!.id);
          await list.reload();
        }}
      />
    </>
  );
}
