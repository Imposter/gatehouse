import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useUI } from "../App";
import { usePeopleApi, type Upstream, type UserInvitation, type UserRow } from "./api/people";
import { useConsole, useRoute, usePage } from "./context";
import { link, linkWith } from "./route";
import {
  ActionError,
  Badge,
  Button,
  CopyField,
  DataTable,
  EmptyState,
  Field,
  FilterChips,
  ListToolbar,
  PageHeader,
  Pager,
  Panel,
  Pending,
  Select,
  SidePanel,
  Split,
  useAsyncAction,
  useList,
  type Column,
} from "./components";
import { mfaKind, userFiltersFrom, userFiltersQuery, type UserFilters, type UserStatus } from "./pages/peopleLogic";
import { PersonCell, replaceHash, StateBadge, stateOf, useUpstreamName, When } from "./pages/peopleParts";

export { UserDetail } from "./UserDetail";

/** Users: a page at a time from the server, searched and filtered (in the hash), and invite. */
export function Users() {
  const { t, locale } = useUI();
  const { can, session } = useConsole();
  const api = usePeopleApi();
  const route = useRoute();
  usePage({ title: t("admin.nav.users") });
  const initial = useMemo(() => userFiltersFrom(route.query), []);
  const [text, setText] = useState(initial.q);
  const [upstreams, setUpstreams] = useState<Upstream[]>([]);
  const [inviting, setInviting] = useState(false);
  const list = useList<UserRow, UserFilters>({
    filters: initial,
    load: async ({ cursor, filters, limit }) => {
      const p = await api.usersPage({ ...filters, cursor, limit });
      setUpstreams(p.upstreams ?? []);
      return { items: p.users, next: p.next_cursor || undefined, total: p.total };
    },
  });
  const f = list.filters;
  // The filters follow the hash: typing replaces it, and a link or Back sets the filters.
  useEffect(() => {
    replaceHash(linkWith(userFiltersQuery(f), "users"));
  }, [f.q, f.status, f.upstream]);
  const fromHash = JSON.stringify(userFiltersFrom(route.query));
  useEffect(() => {
    const h = userFiltersFrom(route.query);
    if (h.q !== f.q || h.status !== f.status || h.upstream !== f.upstream) {
      setText(h.q);
      list.setFilters(h);
    }
  }, [fromHash]);
  // Search as you type, a moment after the last key.
  useEffect(() => {
    if (text.trim() === f.q) return;
    const h = setTimeout(() => list.setFilters({ q: text.trim() }), 300);
    return () => clearTimeout(h);
  }, [text]);

  const names = useMemo(() => new Map(upstreams.map((u) => [u.id, u.name])), [upstreams]);
  const upstreamName = useUpstreamName();
  const n = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  const filtered = !!(f.q || f.status || f.upstream);
  const mfaText = (u: UserRow) => {
    const k = mfaKind(u.mfa);
    return k === "none" ? <span className="gh-admin-muted">{t("admin.people.mfa.none")}</span> : t(`admin.people.mfa.${k}`);
  };
  const cols: Column<UserRow>[] = [
    { key: "user", header: t("admin.col.user"), cell: (u) => <PersonCell id={u.id} name={u.name} email={u.email} />, width: "l" },
    { key: "upstream", header: t("admin.people.signs_in_with"), cell: (u) => upstreamName(u.upstream, names), hideOnPhone: true },
    { key: "last", header: t("admin.col.last_login"), cell: (u) => <When at={u.last_login_at} />, hideOnPhone: true },
    { key: "mfa", header: t("admin.people.mfa"), cell: mfaText, width: "s", hideOnPhone: true },
    { key: "status", header: t("admin.col.status"), cell: (u) => <StateBadge state={stateOf(u)} />, width: "s" },
  ];
  const statusOptions: { value: UserStatus | ""; label: string }[] = [
    { value: "", label: t("admin.people.all") },
    { value: "active", label: t("admin.users.active") },
    { value: "disabled", label: t("admin.users.disabled") },
    { value: "locked", label: t("admin.people.locked") },
    { value: "unverified", label: t("admin.people.unverified") },
  ];
  const clear = () => {
    setText("");
    list.setFilters({ q: "", status: "", upstream: "" });
  };
  const side = inviting ? (
    <SidePanel id="invite" title={t("admin.users.invite")} onClose={() => setInviting(false)}>
      <InviteForm onClose={() => setInviting(false)} onDone={list.reload} />
    </SidePanel>
  ) : undefined;
  return (
    <>
      <PageHeader
        title={t("admin.nav.users")}
        subtitle={t("admin.people.users_subtitle", { realm: session.realm })}
        actions={
          can("operator") && (
            <Button variant="primary" aria-expanded={inviting} aria-controls={inviting ? "invite" : undefined} onClick={() => setInviting((v) => !v)}>
              {t("admin.users.invite")}
            </Button>
          )
        }
      />
      <Split side={side}>
        <div className="gh-admin-people-stack">
          <ListToolbar
            search={{ label: t("admin.people.search_users"), placeholder: t("admin.people.search_placeholder"), value: text, onChange: setText, onSubmit: () => list.setFilters({ q: text.trim() }) }}
            count={list.total !== undefined ? t("admin.people.users_count", { n: n.format(list.total) }) : undefined}
          >
            <FilterChips label={t("admin.col.status")} value={f.status} onChange={(status) => list.setFilters({ status })} options={statusOptions} />
            <div className="gh-admin-people-toolbar-select">
              <Select
                label={t("admin.people.signs_in_with")}
                hideLabel
                value={f.upstream}
                onChange={(upstream) => list.setFilters({ upstream })}
                options={[
                  { value: "", label: t("admin.people.signs_in_any") },
                  { value: "local", label: t("admin.people.password") },
                  ...upstreams.map((u) => ({ value: u.id, label: u.name })),
                  ...(f.upstream && f.upstream !== "local" && !names.has(f.upstream) ? [{ value: f.upstream, label: f.upstream }] : []),
                ]}
              />
            </div>
          </ListToolbar>
          <Panel flush>
            {!list.ready ? (
              <Pending err={list.err} onRetry={list.reload} />
            ) : (
              <DataTable
                caption={t("admin.nav.users")}
                columns={cols}
                rows={list.items}
                rowKey={(u) => u.id}
                rowHref={(u) => link("users", u.id)}
                empty={
                  <EmptyState
                    title={filtered ? t("admin.users.none") : t("admin.people.no_users")}
                    action={filtered ? <Button onClick={clear}>{t("admin.list.clear_filters")}</Button> : undefined}
                  />
                }
              />
            )}
          </Panel>
          <Pager {...list.pager} />
        </div>
      </Split>
    </>
  );
}

/** The invite form in the side panel: email and name; then the link to pass on. */
function InviteForm({ onClose, onDone }: { onClose: () => void; onDone: () => unknown }) {
  const { t } = useUI();
  const api = usePeopleApi();
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [done, setDone] = useState<UserInvitation>();
  const act = useAsyncAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(() => api.invite(email.trim(), name.trim()), {
      success: t("admin.people.invited_toast", { email: email.trim() }),
      then: async (r) => {
        setDone(r);
        await onDone();
      },
    });
  };
  if (done) {
    return (
      <div className="gh-admin-people-stack">
        <p>{t(done.emailed ? "admin.users.invited_emailed" : "admin.users.invited", { email: done.user.email ?? "" })}</p>
        <CopyField label={t("admin.people.invite_link")} value={done.link} />
        <div className="gh-admin-people-actions">
          <Button onClick={() => (setDone(undefined), setEmail(""), setName(""))}>{t("admin.people.invite_another")}</Button>
          <Button variant="primary" onClick={onClose}>
            {t("admin.done")}
          </Button>
        </div>
        {done.user.id && (
          <p>
            <a href={link("users", done.user.id)}>{t("admin.people.open_user")}</a>
          </p>
        )}
      </div>
    );
  }
  return (
    <form className="gh-admin-people-stack" onSubmit={submit}>
      <Field label={t("admin.col.email")} type="email" value={email} onChange={setEmail} required autoComplete="off" autoFocus />
      <Field label={t("admin.col.name")} value={name} onChange={setName} hint={t("admin.people.invite_name_hint")} autoComplete="off" />
      <p className="gh-admin-muted">{t("admin.people.invite_body")}</p>
      <ActionError err={act.err} />
      <div className="gh-admin-people-actions">
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy} disabled={!email.trim()}>
          {t("admin.people.send")}
        </Button>
      </div>
    </form>
  );
}

/** A badge for an account another system manages. */
export function DirectoryBadge({ kind, id }: { kind: "ldap" | "scim"; id: string }) {
  const { t } = useUI();
  return <Badge tone="info">{t(kind === "ldap" ? "admin.people.managed_ldap" : "admin.people.managed_scim", { id })}</Badge>;
}
