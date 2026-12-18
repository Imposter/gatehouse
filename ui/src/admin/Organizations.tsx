import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useUI } from "../App";
import { ApiError } from "../api";
import type { Organization, OrgInvite } from "./adminApi";
import { usePeopleApi, type OrgFull, type OrgInvitation, type OrgMemberRow, type Upstream } from "./api/people";
import { useConsole, useRoute, usePage } from "./context";
import { link, linkWith } from "./route";
import {
  ActionError,
  BadgeList,
  Button,
  Checkbox,
  ChipsField,
  ConfirmDialog,
  CopyField,
  DataTable,
  Dialog,
  DialogFooter,
  EmptyState,
  Facts,
  Field,
  Fieldset,
  ListToolbar,
  localPage,
  Muted,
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
  useFormat,
  useList,
  useLoad,
  WhenCell,
  type Column,
  type TabItem,
} from "./components";
import { slugify } from "./pages/peopleLogic";
import { FormActions, OrgRoles, PersonCell, replaceHash, useOrgRole, usePlural, useUpstreamName, useUpstreams, UserPicker } from "./pages/peopleParts";

const baseRoles = ["member", "admin", "owner"] as const;

/** Organizations: searched, and New organization (admins). */
export function Orgs() {
  const { t } = useUI();
  const { api, can } = useConsole();
  const route = useRoute();
  const upstreamName = useUpstreamName();
  usePage({ title: t("admin.nav.organizations") });
  const [creating, setCreating] = useState(false);
  // The API answers 404 while organizations are off in the config: a state, not an error.
  const [off, setOff] = useState(false);
  const list = useList<Organization, { q: string }>({
    filters: { q: route.query.q ?? "" },
    load: async ({ cursor, filters, limit }) => {
      const q = filters.q.trim().toLowerCase();
      const all = await api.orgs().then(
        (r) => (setOff(false), r.organizations),
        (e) => (e instanceof ApiError && e.status === 404 ? (setOff(true), []) : Promise.reject(e)),
      );
      const hits = q ? all.filter((o) => o.name.toLowerCase().includes(q) || o.slug.includes(q) || (o.domains ?? []).some((d) => d.includes(q))) : all;
      return localPage(hits, cursor, limit);
    },
  });
  useEffect(() => replaceHash(linkWith({ q: list.filters.q.trim() || undefined }, "organizations")), [list.filters.q]);
  const cols: Column<Organization>[] = [
    { key: "name", header: t("admin.col.name"), cell: (o) => o.name, width: "m" },
    { key: "slug", header: t("admin.col.slug"), cell: (o) => <span className="font-mono text-[0.8125rem]">{o.slug}</span>, nowrap: true, width: "s" },
    { key: "domains", header: t("admin.col.domains"), cell: (o) => <BadgeList values={o.domains ?? []} mono />, hideOnPhone: true },
    { key: "up", header: t("admin.people.home_upstream"), cell: (o) => (o.upstream ? upstreamName(o.upstream) : null), nowrap: true, width: "s", hideOnPhone: true },
    { key: "created", header: t("admin.col.created"), cell: (o) => <WhenCell unix={o.created_at} />, width: "s", hideOnPhone: true },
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
          can("admin") &&
          !off && (
            <Button variant="primary" aria-expanded={creating} aria-controls={creating ? "new-org" : undefined} onClick={() => setCreating((v) => !v)}>
              {t("admin.orgs.create")}
            </Button>
          )
        }
      />
      {off ? (
        <EmptyState title={t("admin.orgs.off")} body={t("admin.orgs.off_body")} />
      ) : (
        <Split side={side}>
          <div className="flex min-w-0 flex-col gap-4">
            <ListToolbar search={{ label: t("admin.people.search_orgs"), value: list.filters.q, onChange: (q) => list.setFilters({ q }) }} count={list.total} noun="organizations" />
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
      )}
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
    <form className="flex flex-col gap-3.5" onSubmit={submit}>
      <Field label={t("admin.col.name")} value={name} onChange={(v) => (setName(v), !slugTouched && setSlug(slugify(v)))} required autoFocus autoComplete="off" />
      <Field label={t("admin.col.slug")} value={slug} onChange={(v) => (setSlug(v), setSlugTouched(true))} required mono hint={t("admin.people.slug_hint")} autoComplete="off" />
      <ChipsField label={t("admin.col.domains")} values={domains} onChange={setDomains} placeholder="example.com" hint={t("admin.people.domains_hint")} />
      <UpstreamSelect upstreams={upstreams} value={upstream} onChange={setUpstream} />
      <ActionError err={act.err} />
      <FormActions>
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy} disabled={!name.trim() || !slug.trim()}>
          {t("admin.create")}
        </Button>
      </FormActions>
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
  const { t } = useUI();
  const format = useFormat();
  const plural = usePlural();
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
  const upName = (u: string) => upstreams.find((x) => x.id === u)?.name ?? u;
  return (
    <>
      <PageHeader
        title={data.name}
        subtitle={
          <>
            <span className="font-mono text-[0.8125rem]">{data.slug}</span> · {format.count(data.members.length, "members")}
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
            { label: t("admin.col.domains"), value: data.domains?.length ? <BadgeList values={data.domains} mono max={99} /> : undefined },
            {
              label: t("admin.people.home_upstream"),
              value: data.upstream ? (
                <span className="flex flex-col leading-snug">
                  <span>{upName(data.upstream)}</span>
                  <span className="text-[0.8125rem] text-muted-foreground">{t("admin.people.home_upstream_hint")}</span>
                </span>
              ) : (
                <Muted>{t("admin.people.home_upstream_none")}</Muted>
              ),
            },
            { label: t("admin.col.created"), value: <WhenCell unix={data.created_at} /> },
          ]}
        />
      </Panel>
      {tab === "members" && <OrgMembers org={data} reload={reload} onInvite={() => setDialog("invite")} />}
      {tab === "invitations" && <OrgInvites org={data} reload={reload} />}
      {tab === "settings" && <OrgSettings org={data} upstreams={upstreams} reload={reload} onDelete={() => setDialog("delete")} />}
      <InviteDialog open={dialog === "invite"} onClose={() => setDialog(undefined)} org={data} reload={reload} />
      <TypedConfirmDialog
        open={dialog === "delete"}
        onClose={() => setDialog(undefined)}
        title={t("admin.people.delete_org_title", { name: data.name })}
        body={t("admin.people.delete_org_body")}
        consequences={[plural("admin.people.delete_org_members", data.members.length), plural("admin.people.delete_org_invites", data.invitations.length), t("admin.people.delete_org_grants")]}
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
  const { t } = useUI();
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
      cell: (m) => <OrgRoles roles={[m.role, ...m.roles]} />,
    },
    { key: "joined_at", header: t("admin.people.joined"), cell: (m) => <WhenCell unix={m.joined_at} />, width: "s", hideOnPhone: true },
    {
      key: "actions",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "m",
      cell: (m) =>
        admin ? (
          <span className="inline-flex justify-end gap-1.5">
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
        <div className="flex flex-col gap-3.5 border-b border-border-subtle px-4 py-3.5">
          <ListToolbar search={{ label: t("admin.people.filter_members"), value: list.filters.q, onChange: (q) => list.setFilters({ q }) }} count={list.total ?? org.members.length} noun="members" />
          {admin && (
            <form
              className="flex flex-wrap items-end gap-3"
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
              <div className="min-w-0 flex-[1_1_18rem]">
                <UserPicker key={pickKey} label={t("admin.people.add_member")} onPick={setPick} exclude={memberIds} />
              </div>
              <div>
                <Select label={t("admin.col.role")} value={role} onChange={setRole} options={baseRoles.map((r) => ({ value: r, label: orgRole(r) }))} />
              </div>
              <Button type="submit" disabled={!pick} busy={add.busy}>
                {t("admin.add")}
              </Button>
              {add.err ? (
                <div className="basis-full">
                  <ActionError err={add.err} />
                </div>
              ) : null}
            </form>
          )}
        </div>
        {!list.ready ? (
          <div className="px-4">
            <Pending err={list.err} />
          </div>
        ) : (
          <DataTable
            caption={t("admin.orgs.members")}
            columns={cols}
            rows={list.items}
            rowKey={(m) => m.user.id}
            rowHref={(m) => link("users", m.user.id)}
            empty={
              <div className="p-4">
                <EmptyState
                  title={list.filters.q ? t("admin.people.no_members_match") : t("admin.people.no_members")}
                  action={admin && !list.filters.q ? <Button onClick={onInvite}>{t("admin.people.invite_member")}</Button> : undefined}
                />
              </div>
            }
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
      className="flex flex-col gap-3.5"
      onSubmit={(e) => {
        e.preventDefault();
        act.run(() => api.setOrgMember(org.id, member.user.id, role, roles), { inline: true, success: t("admin.people.roles_saved"), then: async () => (onClose(), await reload()) });
      }}
    >
      <RolesFields org={org} role={role} roles={roles} onRole={setRole} onRoles={setRoles} />
      <ActionError err={act.err} />
      <DialogFooter>
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy}>
          {t("admin.save")}
        </Button>
      </DialogFooter>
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
      <div className="flex flex-col gap-3.5">
        <p className="m-0">{t(done.emailed ? "admin.people.org_invited_emailed" : "admin.people.org_invited", { email: done.invitation.email })}</p>
        <CopyField label={t("admin.people.invite_link")} value={done.link} hint={t("admin.people.org_invite_link_hint")} />
        <DialogFooter>
          <Button variant="primary" onClick={onClose}>
            {t("admin.done")}
          </Button>
        </DialogFooter>
      </div>
    );
  }
  return (
    <form
      className="flex flex-col gap-3.5"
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
      <DialogFooter>
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy} disabled={!email.trim()}>
          {t("admin.people.send")}
        </Button>
      </DialogFooter>
    </form>
  );
}

function InviteTable({ org, rows, reload }: { org: OrgFull; rows: OrgInvite[]; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const { api, can } = useConsole();
  const [revoking, setRevoking] = useState<OrgInvite>();
  const byId = useMemo(() => new Map(org.members.map((m) => [m.user.id, m.user.email || m.user.name || m.user.id])), [org.members]);
  const cols: Column<OrgInvite>[] = [
    { key: "email", header: t("admin.col.email"), cell: (i) => i.email, truncate: (i) => i.email, width: "l" },
    { key: "role", header: t("admin.people.roles"), cell: (i) => <OrgRoles roles={[i.role, ...(i.roles ?? [])]} /> },
    {
      key: "by",
      header: t("admin.people.invited_by"),
      cell: (i) => (i.invited_by ? (byId.get(i.invited_by) ?? i.invited_by) : t("admin.people.realm_admin")),
      truncate: (i) => i.invited_by,
      hideOnPhone: true,
    },
    { key: "expires_at", header: t("admin.col.expires"), cell: (i) => <WhenCell unix={i.expires_at} />, width: "s" },
    {
      key: "actions",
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
      <DataTable
        caption={t("admin.orgs.invitations")}
        columns={cols}
        rows={rows}
        rowKey={(i) => i.id}
        empty={
          <div className="p-4">
            <EmptyState title={t("admin.people.no_invitations")} />
          </div>
        }
      />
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
        <Muted>{t("admin.people.admins_change")}</Muted>
      </Panel>
    );
  }
  const changed = name.trim() !== org.name || domains.join(",") !== (org.domains ?? []).join(",") || upstream !== (org.upstream ?? "");
  return (
    <>
      <Panel title={t("admin.nav.settings")} note={t("admin.people.admins_edit")}>
        <form
          className="flex max-w-160 flex-col gap-3.5"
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
          <FormActions>
            <Button type="submit" variant="primary" busy={act.busy} disabled={!changed || !name.trim()}>
              {t("admin.save")}
            </Button>
          </FormActions>
        </form>
      </Panel>
      <Panel
        title={t("admin.people.danger_zone")}
        actions={
          <Button variant="danger" onClick={onDelete}>
            {t("admin.orgs.delete")}
          </Button>
        }
      >
        <Muted>{t("admin.people.delete_org_body")}</Muted>
      </Panel>
    </>
  );
}
