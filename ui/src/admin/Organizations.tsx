import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useUI } from "../App";
import type { Organization, OrgInvite } from "./adminApi";
import { usePeopleApi, type OrgFull, type OrgInvitation, type OrgMemberRow, type Upstream } from "./api/people";
import { useConsole, useRoute, usePage } from "./context";
import { link, linkWith } from "./route";
import {
  ActionError,
  Badge,
  Button,
  Checkbox,
  ChipsField,
  ConfirmDialog,
  CopyField,
  DataTable,
  Dialog,
  EmptyState,
  Facts,
  Field,
  Fieldset,
  ListToolbar,
  localPage,
  PageHeader,
  Pager,
  Panel,
  Pending,
  Select,
  SidePanel,
  Split,
  Tabs,
  TypedConfirmDialog,
  activeTab,
  useAsyncAction,
  useList,
  useLoad,
  type Column,
  type TabItem,
} from "./components";
import { slugify } from "./pages/peopleLogic";
import { PersonCell, replaceHash, useOrgRole, UserPicker, When } from "./pages/peopleParts";

const baseRoles = ["member", "admin", "owner"] as const;

/** The realm's sign-in providers (the user list's answer carries them), for an organization's home upstream. */
function useUpstreams() {
  const api = usePeopleApi();
  return useLoad<Upstream[]>(() => api.usersPage({ limit: 1 }).then((p) => p.upstreams ?? []), []);
}

/** Organizations: searched, and New organization (admins). */
export function Orgs() {
  const { t, fmt, locale } = useUI();
  const { api, can } = useConsole();
  const route = useRoute();
  usePage({ title: t("admin.nav.organizations") });
  const [creating, setCreating] = useState(false);
  const list = useList<Organization, { q: string }>({
    filters: { q: route.query.q ?? "" },
    load: async ({ cursor, filters, limit }) => {
      const q = filters.q.trim().toLowerCase();
      const all = (await api.orgs()).organizations;
      const hits = q ? all.filter((o) => o.name.toLowerCase().includes(q) || o.slug.includes(q) || (o.domains ?? []).some((d) => d.includes(q))) : all;
      return localPage(hits, cursor, limit);
    },
  });
  useEffect(() => replaceHash(linkWith({ q: list.filters.q.trim() || undefined }, "organizations")), [list.filters.q]);
  const n = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  const cols: Column<Organization>[] = [
    { key: "name", header: t("admin.col.name"), cell: (o) => o.name, width: "m" },
    { key: "slug", header: t("admin.col.slug"), cell: (o) => <span className="gh-admin-mono">{o.slug}</span>, width: "s" },
    { key: "domains", header: t("admin.col.domains"), cell: (o) => (o.domains?.length ? o.domains.join(", ") : "—"), hideOnPhone: true },
    { key: "up", header: t("admin.people.home_upstream"), cell: (o) => o.upstream || "—", width: "s", hideOnPhone: true },
    { key: "created", header: t("admin.col.created"), cell: (o) => fmt.date(o.created_at), width: "s", hideOnPhone: true },
  ];
  const side = creating ? (
    <SidePanel id="new-org" title={t("admin.orgs.create")} onClose={() => setCreating(false)}>
      <NewOrg onClose={() => setCreating(false)} />
    </SidePanel>
  ) : undefined;
  return (
    <>
      <PageHeader
        title={t("admin.nav.organizations")}
        subtitle={t("admin.people.orgs_subtitle")}
        actions={
          can("admin") && (
            <Button variant="primary" aria-expanded={creating} aria-controls={creating ? "new-org" : undefined} onClick={() => setCreating((v) => !v)}>
              {t("admin.orgs.create")}
            </Button>
          )
        }
      />
      <Split side={side}>
        <div className="gh-admin-people-stack">
          <ListToolbar
            search={{ label: t("admin.people.search_orgs"), value: list.filters.q, onChange: (q) => list.setFilters({ q }) }}
            count={list.total !== undefined ? t("admin.people.orgs_count", { n: n.format(list.total) }) : undefined}
          />
          <Panel flush>
            {!list.ready ? (
              <Pending err={list.err} onRetry={list.reload} />
            ) : (
              <DataTable
                caption={t("admin.nav.organizations")}
                columns={cols}
                rows={list.items}
                rowKey={(o) => o.id}
                rowHref={(o) => link("organizations", o.slug || o.id)}
                empty={
                  <EmptyState
                    title={list.filters.q ? t("admin.people.no_orgs_match") : t("admin.orgs.none")}
                    action={list.filters.q ? <Button onClick={() => list.setFilters({ q: "" })}>{t("admin.list.clear_filters")}</Button> : undefined}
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

function NewOrg({ onClose }: { onClose: () => void }) {
  const { t } = useUI();
  const api = usePeopleApi();
  const upstreams = useUpstreams();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugTouched, setSlugTouched] = useState(false);
  const [domains, setDomains] = useState<string[]>([]);
  const [upstream, setUpstream] = useState("");
  const act = useAsyncAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(() => api.createOrg({ name: name.trim(), slug: slug.trim(), domains, upstream }), {
      success: t("admin.people.org_created", { name: name.trim() }),
      then: (o) => {
        window.location.hash = link("organizations", o.slug || o.id);
      },
    });
  };
  return (
    <form className="gh-admin-people-stack" onSubmit={submit}>
      <Field label={t("admin.col.name")} value={name} onChange={(v) => (setName(v), !slugTouched && setSlug(slugify(v)))} required autoFocus autoComplete="off" />
      <Field label={t("admin.col.slug")} value={slug} onChange={(v) => (setSlug(v), setSlugTouched(true))} required mono hint={t("admin.people.slug_hint")} autoComplete="off" />
      <ChipsField label={t("admin.col.domains")} values={domains} onChange={setDomains} placeholder="example.com" hint={t("admin.people.domains_hint")} />
      <UpstreamSelect upstreams={upstreams.data ?? []} value={upstream} onChange={setUpstream} />
      <ActionError err={act.err} />
      <div className="gh-admin-people-actions">
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy} disabled={!name.trim() || !slug.trim()}>
          {t("admin.create")}
        </Button>
      </div>
    </form>
  );
}

function UpstreamSelect({ upstreams, value, onChange }: { upstreams: Upstream[]; value: string; onChange: (v: string) => void }) {
  const { t } = useUI();
  const known = upstreams.filter((u) => u.kind === "upstream");
  return (
    <Select
      label={t("admin.people.home_upstream")}
      value={value}
      onChange={onChange}
      hint={t("admin.people.home_upstream_hint")}
      options={[
        { value: "", label: t("admin.people.home_upstream_none") },
        ...known.map((u) => ({ value: u.id, label: u.name })),
        ...(value && !known.some((u) => u.id === value) ? [{ value, label: value }] : []),
      ]}
    />
  );
}

type OrgDialog = "invite" | "delete";

/** One organization: summary, then Members, Invitations and Settings tabs. */
export function OrgDetail({ id }: { id: string }) {
  const { t, fmt } = useUI();
  const { can, api: adminApi } = useConsole();
  const api = usePeopleApi();
  const route = useRoute();
  const upstreams = useUpstreams();
  const { data, err, reload } = useLoad(() => api.org(id), [id]);
  const [dialog, setDialog] = useState<OrgDialog>();
  const title = data?.name ?? id;
  usePage({ title, crumbs: [{ label: t("admin.nav.organizations"), href: link("organizations") }, { label: title }] });
  if (!data) return <Pending err={err} onRetry={reload} />;
  const admin = can("admin");
  const tabs: TabItem[] = [
    { id: "members", label: t("admin.orgs.members"), count: data.members.length },
    { id: "invitations", label: t("admin.orgs.invitations"), count: data.invitations.length },
    { id: "settings", label: t("admin.nav.settings") },
  ];
  const tab = activeTab(tabs, route.tab);
  const upName = (u?: string) => (u ? (upstreams.data?.find((x) => x.id === u)?.name ?? u) : t("admin.people.home_upstream_none"));
  return (
    <>
      <PageHeader
        title={data.name}
        subtitle={
          <>
            <span className="gh-admin-mono">{data.slug}</span> · {t("admin.people.members_count", { n: String(data.members.length) })}
          </>
        }
        actions={
          admin && (
            <>
              <Button variant="danger" onClick={() => setDialog("delete")}>
                {t("admin.orgs.delete")}
              </Button>
              <Button variant="primary" onClick={() => setDialog("invite")}>
                {t("admin.people.invite_member")}
              </Button>
            </>
          )
        }
      />
      <Tabs label={t("admin.people.org_sections")} tabs={tabs} current={route.tab} base={["organizations", id]} />
      <Panel>
        <Facts
          columns={2}
          items={[
            { label: t("admin.col.id"), value: data.id, mono: true },
            { label: t("admin.col.domains"), value: data.domains?.length ? data.domains.join(", ") : "—" },
            {
              label: t("admin.people.home_upstream"),
              value: data.upstream ? (
                <span className="gh-admin-people-person">
                  <span>{upName(data.upstream)}</span>
                  <span className="gh-admin-people-sub">{t("admin.people.home_upstream_hint")}</span>
                </span>
              ) : (
                t("admin.people.home_upstream_none")
              ),
            },
            { label: t("admin.col.created"), value: fmt.date(data.created_at) },
          ]}
        />
      </Panel>
      {tab === "members" && <OrgMembers org={data} reload={reload} onInvite={() => setDialog("invite")} />}
      {tab === "invitations" && <OrgInvites org={data} reload={reload} />}
      {tab === "settings" && <OrgSettings org={data} upstreams={upstreams.data ?? []} reload={reload} onDelete={() => setDialog("delete")} />}
      <InviteDialog open={dialog === "invite"} onClose={() => setDialog(undefined)} org={data} reload={reload} />
      <TypedConfirmDialog
        open={dialog === "delete"}
        onClose={() => setDialog(undefined)}
        title={t("admin.people.delete_org_title", { name: data.name })}
        body={t("admin.people.delete_org_body")}
        consequences={[
          t("admin.people.delete_org_members", { n: String(data.members.length) }),
          t("admin.people.delete_org_invites", { n: String(data.invitations.length) }),
          t("admin.people.delete_org_grants"),
        ]}
        expected={data.slug}
        confirmLabel={t("admin.orgs.delete")}
        success={t("admin.people.org_deleted", { name: data.name })}
        onConfirm={async () => {
          await adminApi.deleteOrg(data.id);
          window.location.hash = link("organizations");
        }}
      />
    </>
  );
}

/** Members: filter, add (admins), the table with roles, and the pending invitations. */
function OrgMembers({ org, reload, onInvite }: { org: OrgFull; reload: () => Promise<unknown>; onInvite: () => void }) {
  const { t, fmt } = useUI();
  const { api, can } = useConsole();
  const people = usePeopleApi();
  const orgRole = useOrgRole();
  const admin = can("admin");
  const [pick, setPick] = useState("");
  const [pickKey, setPickKey] = useState(0);
  const [role, setRole] = useState<string>("member");
  const [editing, setEditing] = useState<OrgMemberRow>();
  const [removing, setRemoving] = useState<OrgMemberRow>();
  const add = useAsyncAction();
  const memberIds = useMemo(() => new Set(org.members.map((m) => m.user.id)), [org.members]);
  const list = useList<OrgMemberRow, { q: string }>({
    filters: { q: "" },
    limit: 25,
    deps: [org],
    load: async ({ cursor, filters, limit }) => {
      const q = filters.q.trim().toLowerCase();
      const hits = q ? org.members.filter((m) => [m.user.name, m.user.email, m.user.id].some((v) => v?.toLowerCase().includes(q))) : org.members;
      return localPage(hits, cursor, limit);
    },
  });
  const cols: Column<OrgMemberRow>[] = [
    { key: "user", header: t("admin.col.user"), cell: (m) => <PersonCell id={m.user.id} name={m.user.name} email={m.user.email} />, width: "l" },
    {
      key: "roles",
      header: t("admin.people.roles"),
      cell: (m) => (
        <span className="gh-admin-people-inline">
          {[m.role, ...m.roles].map((r) => (
            <Badge key={r} tone={r === "owner" ? "accent" : "neutral"}>
              {orgRole(r)}
            </Badge>
          ))}
        </span>
      ),
    },
    { key: "joined", header: t("admin.people.joined"), cell: (m) => (m.joined_at ? fmt.date(m.joined_at) : "—"), width: "s", hideOnPhone: true },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "m",
      cell: (m) =>
        admin ? (
          <span className="gh-admin-people-rowactions">
            <Button small onClick={() => setEditing(m)} aria-label={t("admin.people.edit_roles_named", { name: m.user.name || m.user.email || m.user.id })}>
              {t("admin.people.edit_roles")}
            </Button>
            <Button small variant="danger" onClick={() => setRemoving(m)} aria-label={t("admin.remove_named", { name: m.user.name || m.user.email || m.user.id })}>
              {t("admin.remove")}
            </Button>
          </span>
        ) : null,
    },
  ];
  const pending = org.invitations.slice(0, 3);
  return (
    <>
      <Panel title={t("admin.orgs.members")} flush id="members">
        <div className="gh-admin-people-panelbar">
          <ListToolbar search={{ label: t("admin.people.filter_members"), value: list.filters.q, onChange: (q) => list.setFilters({ q }) }} count={t("admin.people.members_count", { n: String(list.total ?? org.members.length) })} />
          {admin && (
            <form
              className="gh-admin-people-addrow"
              aria-label={t("admin.people.add_member")}
              onSubmit={(e) => {
                e.preventDefault();
                if (pick)
                  add.run(() => people.setOrgMember(org.id, pick, role, []), {
                    success: t("admin.people.member_added"),
                    then: async () => {
                      setPick("");
                      setPickKey((k) => k + 1);
                      await reload();
                    },
                  });
              }}
            >
              <UserPicker key={pickKey} label={t("admin.people.add_member")} onPick={setPick} exclude={memberIds} />
              <Select label={t("admin.col.role")} value={role} onChange={setRole} options={baseRoles.map((r) => ({ value: r, label: orgRole(r) }))} />
              <Button type="submit" disabled={!pick} busy={add.busy}>
                {t("admin.add")}
              </Button>
              <ActionError err={add.err} />
            </form>
          )}
        </div>
        {!list.ready ? (
          <Pending err={list.err} />
        ) : (
          <DataTable
            caption={t("admin.orgs.members")}
            columns={cols}
            rows={list.items}
            rowKey={(m) => m.user.id}
            rowHref={(m) => link("users", m.user.id)}
            empty={<EmptyState title={list.filters.q ? t("admin.people.no_members_match") : t("admin.people.no_members")} action={admin && !list.filters.q ? <Button onClick={onInvite}>{t("admin.people.invite_member")}</Button> : undefined} />}
          />
        )}
      </Panel>
      <Pager {...list.pager} />
      {pending.length > 0 && (
        <Panel title={t("admin.people.pending_invitations")} flush actions={<a href={link("organizations", org.slug || org.id, "invitations")}>{t("admin.people.see_all_invitations")}</a>}>
          <InviteTable org={org} rows={pending} reload={reload} />
        </Panel>
      )}
      <EditRolesDialog member={editing} onClose={() => setEditing(undefined)} org={org} reload={reload} />
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(undefined)}
        title={t("admin.people.remove_org_member_title", { name: removing?.user.name || removing?.user.email || "", org: org.name })}
        body={t("admin.people.remove_org_member_body")}
        confirmLabel={t("admin.remove")}
        success={t("admin.people.member_removed")}
        onConfirm={async () => {
          await api.removeOrgMember(org.id, removing!.user.id);
          await reload();
        }}
      />
    </>
  );
}

/** A base role (owner, admin, member) and any custom roles, for a member or an invitation. */
function RolesFields({ org, role, roles, onRole, onRoles }: { org: OrgFull; role: string; roles: string[]; onRole: (r: string) => void; onRoles: (r: string[]) => void }) {
  const { t } = useUI();
  const orgRole = useOrgRole();
  return (
    <>
      <Select label={t("admin.col.role")} value={role} onChange={onRole} options={baseRoles.map((r) => ({ value: r, label: orgRole(r) }))} hint={t(`admin.people.org_role_hint.${role}`)} />
      {org.custom_roles.length > 0 && (
        <Fieldset legend={t("admin.people.custom_roles")}>
          {org.custom_roles.map((r) => (
            <Checkbox key={r} label={r} checked={roles.includes(r)} onChange={(on) => onRoles(on ? [...roles, r] : roles.filter((x) => x !== r))} />
          ))}
        </Fieldset>
      )}
    </>
  );
}

function EditRolesDialog({ member, onClose, org, reload }: { member?: OrgMemberRow; onClose: () => void; org: OrgFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  return (
    <Dialog open={!!member} onClose={onClose} title={t("admin.people.edit_roles_title", { name: member?.user.name || member?.user.email || "" })} tone="accent">
      {member && <EditRolesBody member={member} onClose={onClose} org={org} reload={reload} />}
    </Dialog>
  );
}

function EditRolesBody({ member, onClose, org, reload }: { member: OrgMemberRow; onClose: () => void; org: OrgFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const api = usePeopleApi();
  const [role, setRole] = useState(member.role);
  const [roles, setRoles] = useState(member.roles);
  const act = useAsyncAction();
  return (
    <form
      className="gh-admin-people-stack"
      onSubmit={(e) => {
        e.preventDefault();
        act.run(() => api.setOrgMember(org.id, member.user.id, role, roles), { inline: true, success: t("admin.people.roles_saved"), then: async () => (onClose(), await reload()) });
      }}
    >
      <RolesFields org={org} role={role} roles={roles} onRole={setRole} onRoles={setRoles} />
      <ActionError err={act.err} />
      <div className="gh-admin-dialog-foot">
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy}>
          {t("admin.save")}
        </Button>
      </div>
    </form>
  );
}

function InviteDialog({ open, onClose, org, reload }: { open: boolean; onClose: () => void; org: OrgFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  return (
    <Dialog open={open} onClose={onClose} title={t("admin.people.invite_to", { org: org.name })} tone="accent">
      {open && <InviteBody onClose={onClose} org={org} reload={reload} />}
    </Dialog>
  );
}

function InviteBody({ onClose, org, reload }: { onClose: () => void; org: OrgFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const api = usePeopleApi();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const [roles, setRoles] = useState<string[]>([]);
  const [done, setDone] = useState<OrgInvitation>();
  const act = useAsyncAction();
  if (done) {
    return (
      <div className="gh-admin-people-stack">
        <p>{t(done.emailed ? "admin.people.org_invited_emailed" : "admin.people.org_invited", { email: done.invitation.email })}</p>
        <CopyField label={t("admin.people.invite_link")} value={done.link} hint={t("admin.people.org_invite_link_hint")} />
        <div className="gh-admin-dialog-foot">
          <Button variant="primary" onClick={onClose}>
            {t("admin.done")}
          </Button>
        </div>
      </div>
    );
  }
  return (
    <form
      className="gh-admin-people-stack"
      onSubmit={(e) => {
        e.preventDefault();
        act.run(() => api.inviteToOrg(org.id, email.trim(), role, roles), {
          inline: true,
          success: t("admin.people.invited_toast", { email: email.trim() }),
          then: async (r) => {
            setDone(r);
            await reload();
          },
        });
      }}
    >
      <Field label={t("admin.col.email")} type="email" value={email} onChange={setEmail} required autoFocus autoComplete="off" />
      <RolesFields org={org} role={role} roles={roles} onRole={setRole} onRoles={setRoles} />
      <ActionError err={act.err} />
      <div className="gh-admin-dialog-foot">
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

function InviteTable({ org, rows, reload }: { org: OrgFull; rows: OrgInvite[]; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const { api, can } = useConsole();
  const orgRole = useOrgRole();
  const [revoking, setRevoking] = useState<OrgInvite>();
  const byId = useMemo(() => new Map(org.members.map((m) => [m.user.id, m.user.email || m.user.name || m.user.id])), [org.members]);
  const cols: Column<OrgInvite>[] = [
    { key: "email", header: t("admin.col.email"), cell: (i) => i.email, width: "l" },
    { key: "role", header: t("admin.people.roles"), cell: (i) => [i.role, ...(i.roles ?? [])].map(orgRole).join(", ") },
    { key: "by", header: t("admin.people.invited_by"), cell: (i) => (i.invited_by ? byId.get(i.invited_by) ?? i.invited_by : t("admin.people.realm_admin")), hideOnPhone: true },
    { key: "exp", header: t("admin.col.expires"), cell: (i) => <When at={i.expires_at} />, width: "s" },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (i) =>
        can("admin") ? (
          <Button small variant="danger" aria-label={t("admin.people.revoke_invite_named", { email: i.email })} onClick={() => setRevoking(i)}>
            {t("admin.revoke")}
          </Button>
        ) : null,
    },
  ];
  return (
    <>
      <DataTable caption={t("admin.orgs.invitations")} columns={cols} rows={rows} rowKey={(i) => i.id} empty={<EmptyState title={t("admin.people.no_invitations")} />} />
      <ConfirmDialog
        open={!!revoking}
        onClose={() => setRevoking(undefined)}
        title={t("admin.people.revoke_invite_title", { email: revoking?.email ?? "" })}
        body={t("admin.people.revoke_invite_body")}
        confirmLabel={t("admin.revoke")}
        success={t("admin.people.invite_revoked")}
        onConfirm={async () => {
          await api.revokeOrgInvite(org.id, revoking!.id);
          await reload();
        }}
      />
    </>
  );
}

function OrgInvites({ org, reload }: { org: OrgFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  return (
    <Panel title={t("admin.orgs.invitations")} flush>
      <InviteTable org={org} rows={org.invitations} reload={reload} />
    </Panel>
  );
}

/** Settings: name, domains and home upstream (admins edit), and delete. */
function OrgSettings({ org, upstreams, reload, onDelete }: { org: OrgFull; upstreams: Upstream[]; reload: () => Promise<unknown>; onDelete: () => void }) {
  const { t } = useUI();
  const { can } = useConsole();
  const api = usePeopleApi();
  const [name, setName] = useState(org.name);
  const [domains, setDomains] = useState<string[]>(org.domains ?? []);
  const [upstream, setUpstream] = useState(org.upstream ?? "");
  const act = useAsyncAction();
  if (!can("admin")) {
    return (
      <Panel title={t("admin.nav.settings")}>
        <p className="gh-admin-muted">{t("admin.people.admins_change")}</p>
      </Panel>
    );
  }
  const changed = name.trim() !== org.name || domains.join(",") !== (org.domains ?? []).join(",") || upstream !== (org.upstream ?? "");
  return (
    <>
      <Panel title={t("admin.nav.settings")} note={t("admin.people.admins_edit")}>
        <form
          className="gh-admin-people-stack gh-admin-people-form"
          onSubmit={(e) => {
            e.preventDefault();
            act.run(() => api.updateOrg(org.id, { name: name.trim(), domains, upstream }), { success: t("admin.people.org_saved"), then: reload });
          }}
        >
          <Field label={t("admin.col.name")} value={name} onChange={setName} required maxLength={128} />
          <Field label={t("admin.col.slug")} value={org.slug} onChange={() => {}} readOnly mono hint={t("admin.people.slug_fixed")} />
          <ChipsField label={t("admin.col.domains")} values={domains} onChange={setDomains} placeholder="example.com" hint={t("admin.people.domains_hint")} />
          <UpstreamSelect upstreams={upstreams} value={upstream} onChange={setUpstream} />
          <ActionError err={act.err} />
          <div className="gh-admin-people-actions">
            <Button type="submit" variant="primary" busy={act.busy} disabled={!changed || !name.trim()}>
              {t("admin.save")}
            </Button>
          </div>
        </form>
      </Panel>
      <Panel title={t("admin.people.danger_zone")} actions={<Button variant="danger" onClick={onDelete}>{t("admin.orgs.delete")}</Button>}>
        <p className="gh-admin-muted">{t("admin.people.delete_org_body")}</p>
      </Panel>
    </>
  );
}
