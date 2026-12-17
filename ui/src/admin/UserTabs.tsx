import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { useUI } from "../App";
import type { AuditEvent, Grant } from "./adminApi";
import { usePeopleApi, type AttributeDef, type UserFull, type UserIdentity, type UserPasskey, type UserSession } from "./api/people";
import { useConsole } from "./context";
import { link, linkWith } from "./route";
import {
  ActionError,
  Badge,
  Button,
  ButtonLink,
  ChipsField,
  ConfirmDialog,
  DataTable,
  EmptyState,
  Facts,
  Field,
  Icon,
  Pager,
  Panel,
  Pending,
  RadioCards,
  Select,
  Toggle,
  useAsyncAction,
  useList,
  useLoad,
  type Column,
} from "./components";
import { attrInput, attrValue, deviceOf, roleTarget, sameInput, type AttrInput } from "./pages/peopleLogic";
import { nowUnix, useOrgRole, When } from "./pages/peopleParts";
import { SignOutDialog } from "./UserDetail";

// The user page's tabs after Overview: Security, Sessions, Grants, Access, Attributes and
// Activity (UserDetail.tsx has the header, the menu and Overview).

type Props = { data: UserFull; reload: () => Promise<unknown> };

const nameOf = (d: UserFull) => d.user.name || d.user.email || d.user.id;

/** Security: the lockout, the password, second factors, passkeys and linked sign-ins. */
export function UserSecurityTab({ data, reload }: Props) {
  const { t, fmt } = useUI();
  const { can, api: admin } = useConsole();
  const api = usePeopleApi();
  const sec = data.security;
  const name = nameOf(data);
  const locked = sec.locked_until > nowUnix();
  const op = can("operator");
  const unlock = useAsyncAction();
  const [resetting, setResetting] = useState(false);
  const [passkey, setPasskey] = useState<UserPasskey>();
  const [identity, setIdentity] = useState<UserIdentity>();
  const last = sec.sign_in_methods <= 1;
  const pkCols: Column<UserPasskey>[] = [
    { key: "name", header: t("admin.col.name"), cell: (p) => p.name || t("admin.people.passkey_unnamed") },
    { key: "added", header: t("admin.people.added"), cell: (p) => fmt.date(p.created_at), width: "m" },
    { key: "used", header: t("admin.col.last_used"), cell: (p) => <When at={p.last_used_at} />, width: "m", hideOnPhone: true },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (p) =>
        op ? (
          <Button small variant="danger" aria-label={t("admin.people.remove_passkey", { name: p.name || t("admin.people.passkey_unnamed") })} onClick={() => setPasskey(p)}>
            {t("admin.remove")}
          </Button>
        ) : null,
    },
  ];
  const idCols: Column<UserIdentity>[] = [
    {
      key: "up",
      header: t("admin.people.upstream"),
      cell: (i) => (
        <span className="gh-admin-people-inline">
          {i.provider}
          {i.directory && <Badge tone="info">{t("admin.people.directory")}</Badge>}
          {!i.configured && <Badge tone="neutral">{t("admin.people.not_configured")}</Badge>}
        </span>
      ),
      width: "m",
    },
    { key: "sub", header: t("admin.people.subject"), cell: (i) => <span className="gh-admin-mono">{i.subject}</span>, hideOnPhone: true },
    { key: "email", header: t("admin.col.email"), cell: (i) => i.email || "—", hideOnPhone: true },
    { key: "linked", header: t("admin.people.linked"), cell: (i) => fmt.date(i.linked_at), width: "s" },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (i) =>
        op && !i.directory ? (
          <Button small variant="danger" aria-label={t("admin.people.unlink_named", { name: i.provider })} onClick={() => setIdentity(i)}>
            {t("admin.people.unlink")}
          </Button>
        ) : null,
    },
  ];
  return (
    <div className="gh-admin-people-stack">
      {locked ? (
        <div className="gh-admin-people-banner gh-admin-people-banner-warning" role="status">
          <Icon name="lock" />
          <div className="gh-admin-grow">
            <strong>{t("admin.people.locked_banner", { time: fmt.dateTime(sec.locked_until) })}</strong>
          </div>
          {op && (
            <Button busy={unlock.busy} onClick={() => unlock.run(() => admin.unlock(data.user.id), { success: t("admin.users.unlocked"), then: reload })}>
              {t("admin.users.unlock")}
            </Button>
          )}
        </div>
      ) : sec.failed_attempts > 0 ? (
        <div className="gh-admin-people-banner" role="status">
          <Icon name="info" />
          <span className="gh-admin-grow">{t("admin.people.failed_attempts", { n: String(sec.failed_attempts) })}</span>
          {op && (
            <Button small busy={unlock.busy} onClick={() => unlock.run(() => admin.unlock(data.user.id), { success: t("admin.people.counters_cleared"), then: reload })}>
              {t("admin.people.clear_counters")}
            </Button>
          )}
        </div>
      ) : null}
      <ActionError err={unlock.err} />
      {op && (
        <p className="gh-admin-people-note">
          <Icon name="info" size={16} />
          <span>{t("admin.people.fresh_note")}</span>
        </p>
      )}
      <Panel title={t("admin.people.password_and_factors")} id="sf" actions={op && (sec.totp || sec.phone || sec.recovery_codes_left > 0 || sec.passkeys > 0) ? <Button small variant="danger" onClick={() => setResetting(true)}>{t("admin.people.reset_factors")}</Button> : undefined}>
        <ul className="gh-admin-people-rows">
          <FactorRow
            title={t("admin.people.password")}
            detail={sec.password_owner ? t(`admin.people.password_owner.${sec.password_owner}`) : undefined}
            state={sec.has_password ? <Badge tone="success">{t("admin.people.set_up")}</Badge> : <Badge tone="neutral">{t("admin.people.not_set")}</Badge>}
          />
          <FactorRow
            title={t("admin.people.authenticator")}
            detail={t("admin.people.authenticator_hint")}
            state={sec.totp ? <Badge tone="success">{t("admin.people.set_up")}</Badge> : <Badge tone="neutral">{t("admin.people.not_set")}</Badge>}
          />
          <FactorRow
            title={t("admin.people.phone")}
            detail={sec.phone || undefined}
            state={
              sec.phone ? (
                sec.phone_verified ? (
                  <Badge tone="success">{t("admin.people.verified")}</Badge>
                ) : (
                  <Badge tone="warning">{t("admin.people.unverified")}</Badge>
                )
              ) : (
                <Badge tone="neutral">{t("admin.people.not_set")}</Badge>
              )
            }
          />
          <FactorRow
            title={t("admin.people.recovery_codes")}
            detail={t("admin.people.recovery_hint")}
            state={<Badge tone={sec.recovery_codes_left ? "neutral" : "warning"}>{t("admin.people.codes_left", { n: String(sec.recovery_codes_left) })}</Badge>}
          />
        </ul>
      </Panel>
      <Panel title={t("admin.people.passkeys")} id="pk" flush note={t("admin.people.passkeys_count", { n: String(data.passkeys.length) })}>
        <DataTable caption={t("admin.people.passkeys")} columns={pkCols} rows={data.passkeys} rowKey={(p) => p.id} empty={<EmptyState title={t("admin.people.no_passkeys")} />} />
      </Panel>
      <Panel title={t("admin.people.linked_sign_ins")} id="ids" flush note={t("admin.people.linked_hint", { name })}>
        <DataTable caption={t("admin.people.linked_sign_ins")} columns={idCols} rows={data.identities} rowKey={(i) => i.id} empty={<EmptyState title={t("admin.people.no_identities")} />} />
      </Panel>
      <ConfirmDialog
        open={resetting}
        onClose={() => setResetting(false)}
        title={t("admin.people.reset_factors_title", { name })}
        body={t("admin.people.reset_factors_body")}
        consequences={[t("admin.people.reset_factors_list"), t("admin.people.audited_as", { event: "mfa_reset" })]}
        confirmLabel={t("admin.people.reset_factors")}
        success={t("admin.users.mfa_reset")}
        onConfirm={async () => {
          await admin.resetMFA(data.user.id);
          await reload();
        }}
      />
      <ConfirmDialog
        open={!!passkey}
        onClose={() => setPasskey(undefined)}
        title={t("admin.people.remove_passkey_title", { name: passkey?.name || t("admin.people.passkey_unnamed") })}
        body={t("admin.people.remove_passkey_body", { name })}
        consequences={last ? [t("admin.people.last_method")] : undefined}
        confirmLabel={t("admin.remove")}
        success={t("admin.people.passkey_removed")}
        onConfirm={async () => {
          await api.deletePasskey(data.user.id, passkey!.id);
          await reload();
        }}
      />
      <ConfirmDialog
        open={!!identity}
        onClose={() => setIdentity(undefined)}
        title={t("admin.people.unlink_title", { name: identity?.provider ?? "" })}
        body={t("admin.people.unlink_body", { name, provider: identity?.provider ?? "" })}
        consequences={last && identity?.configured ? [t("admin.people.last_method")] : undefined}
        confirmLabel={t("admin.people.unlink")}
        success={t("admin.people.unlinked")}
        onConfirm={async () => {
          await api.unlinkIdentity(data.user.id, identity!.id);
          await reload();
        }}
      />
    </div>
  );
}

function FactorRow({ title, detail, state }: { title: string; detail?: string; state: ReactNode }) {
  return (
    <li className="gh-admin-people-row">
      <span className="gh-admin-people-person">
        <span className="gh-admin-strong">{title}</span>
        {detail && <span className="gh-admin-people-sub">{detail}</span>}
      </span>
      <span className="gh-admin-grow" />
      {state}
    </li>
  );
}

/** Sessions: each signed-in browser, with End; and Sign out everywhere. */
export function UserSessions({ data, reload }: Props) {
  const { t, fmt } = useUI();
  const { can, api: admin } = useConsole();
  const [ending, setEnding] = useState<UserSession>();
  const [all, setAll] = useState(false);
  const op = can("operator");
  const cols: Column<UserSession>[] = [
    { key: "device", header: t("admin.col.device"), cell: (s) => <span className="gh-admin-people-person"><span>{deviceOf(s.user_agent) || t("admin.people.unknown_device")}</span>{s.ip && <span className="gh-admin-people-sub gh-admin-mono">{s.ip}</span>}</span>, width: "l" },
    {
      key: "how",
      header: t("admin.people.signed_in_with"),
      cell: (s) =>
        s.impersonator_id ? (
          <Badge tone="warning">{t("admin.users.impersonated_by", { admin: s.impersonator_id })}</Badge>
        ) : (
          <span className="gh-admin-people-inline">
            {s.upstream === "local" ? t("admin.people.password") : s.upstream}
            {s.amr && <span className="gh-admin-muted gh-admin-mono">{s.amr}</span>}
          </span>
        ),
      hideOnPhone: true,
    },
    { key: "started", header: t("admin.col.started"), cell: (s) => fmt.dateTime(s.created_at), hideOnPhone: true },
    { key: "seen", header: t("admin.col.last_seen"), cell: (s) => <When at={s.last_seen_at} /> },
    { key: "exp", header: t("admin.col.expires"), cell: (s) => <When at={s.expires_at} />, hideOnPhone: true },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (s) =>
        op ? (
          <Button small variant="danger" aria-label={t("admin.people.end_session_named", { device: deviceOf(s.user_agent) || s.id })} onClick={() => setEnding(s)}>
            {t("admin.people.end")}
          </Button>
        ) : null,
    },
  ];
  return (
    <>
      <Panel
        title={t("admin.users.sessions")}
        flush
        actions={op && data.sessions.length > 0 ? <Button small variant="danger" onClick={() => setAll(true)}>{t("admin.people.sign_out_everywhere")}</Button> : undefined}
      >
        <DataTable caption={t("admin.users.sessions")} columns={cols} rows={data.sessions} rowKey={(s) => s.id} empty={<EmptyState title={t("admin.people.no_sessions")} />} />
      </Panel>
      <ConfirmDialog
        open={!!ending}
        onClose={() => setEnding(undefined)}
        title={t("admin.people.end_session_title")}
        body={t("admin.people.end_session_body", { device: ending ? deviceOf(ending.user_agent) || ending.id : "" })}
        confirmLabel={t("admin.people.end")}
        success={t("admin.people.session_ended")}
        onConfirm={async () => {
          await admin.revokeSession(data.user.id, ending!.id);
          await reload();
        }}
      />
      <SignOutDialog open={all} onClose={() => setAll(false)} data={data} reload={reload} />
    </>
  );
}

/** Grants: the apps with access, with Revoke. */
export function UserGrants({ data, reload }: Props) {
  const { t, fmt } = useUI();
  const { can, api: admin } = useConsole();
  const [revoking, setRevoking] = useState<Grant>();
  const cols: Column<Grant>[] = [
    { key: "client", header: t("admin.col.client"), cell: (g) => g.client_id, width: "m" },
    { key: "res", header: t("admin.col.resource"), cell: (g) => g.resource || <span className="gh-admin-muted">{t("admin.people.any")}</span>, hideOnPhone: true },
    { key: "scopes", header: t("admin.col.scopes"), cell: (g) => <Scopes scopes={g.scopes} />, width: "l", hideOnPhone: true },
    { key: "created", header: t("admin.col.created"), cell: (g) => fmt.date(g.created_at), hideOnPhone: true },
    { key: "used", header: t("admin.col.last_used"), cell: (g) => <When at={g.last_used_at} /> },
    { key: "exp", header: t("admin.col.expires"), cell: (g) => fmt.date(g.expires_at), hideOnPhone: true },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (g) =>
        can("operator") ? (
          <Button small variant="danger" aria-label={t("admin.people.revoke_named", { client: g.client_id })} onClick={() => setRevoking(g)}>
            {t("admin.revoke")}
          </Button>
        ) : null,
    },
  ];
  return (
    <>
      <Panel title={t("admin.users.grants")} flush actions={<a href={linkWith({ user: data.user.id, revoked: "1" }, "grants")}>{t("admin.people.grant_history")}</a>}>
        <DataTable caption={t("admin.users.grants")} columns={cols} rows={data.grants} rowKey={(g) => g.id} empty={<EmptyState title={t("admin.people.no_grants")} />} />
      </Panel>
      <ConfirmDialog
        open={!!revoking}
        onClose={() => setRevoking(undefined)}
        title={t("admin.grants.revoke_title", { client: revoking?.client_id ?? "" })}
        body={t("admin.grants.revoke_body")}
        confirmLabel={t("admin.revoke")}
        success={t("admin.grants.revoked_toast")}
        onConfirm={async () => {
          await admin.revokeGrant(revoking!.id);
          await reload();
        }}
      />
    </>
  );
}

/** Scopes as small chips. */
export function Scopes({ scopes }: { scopes: string[] }) {
  return (
    <span className="gh-admin-people-scopes">
      {scopes.map((s) => (
        <code key={s}>{s}</code>
      ))}
    </span>
  );
}

/** Access: groups (operators add and remove), roles and their assignments (admins), organizations. */
export function UserAccess({ data }: { data: UserFull }) {
  const { t, fmt } = useUI();
  const { api, can } = useConsole();
  const id = data.user.id;
  const access = useLoad(() => api.access(id), [id]);
  const groups = useLoad(() => api.groups().then((g) => g.groups), []);
  const orgRole = useOrgRole();
  const act = useAsyncAction();
  const [group, setGroup] = useState("");
  const [removing, setRemoving] = useState<{ role: string; target?: string }>();
  if (!access.data) return <Pending err={access.err} onRetry={access.reload} />;
  const a = access.data;
  const dbGroups = (groups.data ?? []).filter((g) => g.source === "database");
  const direct = new Set(a.paths);
  const targetText = (target?: string) => {
    const r = roleTarget(target);
    return r.client_id ? t("admin.people.target_client", { id: r.client_id }) : r.resource ? t("admin.people.target_resource", { url: r.resource }) : t("admin.users.realm_role");
  };
  const name = nameOf(data);
  return (
    <div className="gh-admin-people-stack">
      <Panel title={t("admin.nav.groups")} id="groups" note={t("admin.people.groups_note")}>
        {a.groups.length === 0 ? (
          <p className="gh-admin-muted">{t("admin.people.no_groups")}</p>
        ) : (
          <ul className="gh-admin-taglist">
            {a.groups.map((g) => {
              const dbg = dbGroups.find((d) => d.name === g || d.path === g);
              const removable = can("operator") && dbg && (direct.has(dbg.path) || direct.has(g));
              return (
                <li key={g}>
                  <a href={link("groups", dbg?.name ?? g)}>{g}</a>
                  {!direct.has(g) && !(dbg && direct.has(dbg.path)) && <span className="gh-admin-muted">{t("admin.people.inherited")}</span>}
                  {removable && (
                    <button
                      type="button"
                      className="gh-admin-iconbutton"
                      disabled={act.busy}
                      aria-label={t("admin.people.leave_group", { group: g })}
                      onClick={() => act.run(() => api.removeMember(dbg.name, id), { success: t("admin.people.group_removed", { group: g }), then: access.reload })}
                    >
                      <Icon name="close" size={14} />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
        {can("operator") && dbGroups.length > 0 && (
          <form
            className="gh-admin-filter"
            onSubmit={(e) => {
              e.preventDefault();
              if (group) act.run(() => api.addMember(group, id), { success: t("admin.people.group_added", { group }), then: async () => (setGroup(""), await access.reload()) });
            }}
          >
            <Select
              label={t("admin.users.add_group")}
              value={group}
              onChange={setGroup}
              options={[{ value: "", label: t("admin.people.choose_group") }, ...dbGroups.filter((g) => !direct.has(g.path) && !a.groups.includes(g.name)).map((g) => ({ value: g.name, label: g.path || g.name }))]}
            />
            <Button type="submit" disabled={!group} busy={act.busy}>
              {t("admin.add")}
            </Button>
          </form>
        )}
        <ActionError err={act.err} />
      </Panel>
      <Panel title={t("admin.nav.roles")} id="roles">
        <Facts
          items={[
            { label: t("admin.people.realm_roles"), value: a.roles.length ? <Tags items={a.roles} /> : "—" },
            ...a.clients.map((c) => ({ label: c.client_id ? t("admin.people.target_client", { id: c.client_id }) : t("admin.people.target_resource", { url: c.resource ?? "" }), value: c.roles.length ? <Tags items={c.roles} /> : "—" })),
          ]}
        />
        <h3 className="gh-admin-people-subhead">{t("admin.people.assignments")}</h3>
        {a.assigned.length === 0 ? (
          <p className="gh-admin-muted">{t("admin.people.no_assignments")}</p>
        ) : (
          <DataTable
            caption={t("admin.people.assignments")}
            columns={[
              { key: "role", header: t("admin.col.role"), cell: (r) => r.role, width: "m" },
              { key: "for", header: t("admin.col.audience"), cell: (r) => targetText(r.target) },
              { key: "at", header: t("admin.people.assigned"), cell: (r) => fmt.date(r.created_at), width: "s", hideOnPhone: true },
              {
                key: "act",
                header: t("admin.actions"),
                srHeader: true,
                align: "end",
                width: "s",
                cell: (r) =>
                  can("admin") ? (
                    <Button small variant="danger" aria-label={t("admin.remove_named", { name: r.role })} onClick={() => setRemoving(r)}>
                      {t("admin.remove")}
                    </Button>
                  ) : null,
              },
            ]}
            rows={a.assigned}
            rowKey={(r) => `${r.role} ${r.target ?? ""}`}
          />
        )}
        {can("admin") && <AssignRole id={id} name={name} onDone={access.reload} />}
      </Panel>
      <Panel title={t("admin.nav.organizations")} id="orgs" flush>
        <DataTable
          caption={t("admin.nav.organizations")}
          columns={[
            { key: "name", header: t("admin.col.name"), cell: (o) => o.name, width: "l" },
            { key: "roles", header: t("admin.people.roles"), cell: (o) => <Tags items={[o.role, ...o.roles].map(orgRole)} /> },
            { key: "joined", header: t("admin.people.joined"), cell: (o) => fmt.date(o.joined_at), width: "s", hideOnPhone: true },
          ]}
          rows={data.organizations}
          rowKey={(o) => o.id}
          rowHref={(o) => link("organizations", o.id)}
          empty={<EmptyState title={t("admin.people.no_orgs")} />}
        />
      </Panel>
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(undefined)}
        title={t("admin.people.unassign_title", { role: removing?.role ?? "" })}
        body={t("admin.people.unassign_body", { name, target: targetText(removing?.target) })}
        confirmLabel={t("admin.remove")}
        success={t("admin.people.unassigned")}
        onConfirm={async () => {
          const r = roleTarget(removing!.target);
          await api.unassignRole(id, removing!.role, r.client_id, r.resource);
          await access.reload();
        }}
      />
    </div>
  );
}

function Tags({ items }: { items: string[] }) {
  return (
    <ul className="gh-admin-taglist">
      {items.map((x) => (
        <li key={x}>{x}</li>
      ))}
    </ul>
  );
}

/** Assign a role: a realm role, or one of a client's or a resource's (admins, fresh sign-in). */
function AssignRole({ id, name, onDone }: { id: string; name: string; onDone: () => Promise<unknown> }) {
  const { t } = useUI();
  const { api } = useConsole();
  const roles = useLoad(() => api.roles().then((r) => r.roles.map((x) => x.name)), []);
  const clients = useLoad(() => api.clients().then((r) => r.clients), []);
  const resources = useLoad(() => api.resources().then((r) => r.resources), []);
  const [kind, setKind] = useState<"realm" | "client" | "resource">("realm");
  const [role, setRole] = useState("");
  const [target, setTarget] = useState("");
  const act = useAsyncAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(() => api.assignRole(id, role.trim(), kind === "client" ? target : "", kind === "resource" ? target : ""), {
      action: t("admin.people.action.assign", { name }),
      success: t("admin.people.assigned_toast", { role: role.trim() }),
      then: async () => {
        setRole("");
        await onDone();
      },
    });
  };
  const listId = "gh-admin-people-roles";
  return (
    <form className="gh-admin-people-assign" onSubmit={submit}>
      <h3 className="gh-admin-people-subhead">{t("admin.people.assign_role")}</h3>
      <RadioCards
        legend={t("admin.col.audience")}
        value={kind}
        onChange={(k) => (setKind(k), setTarget(""))}
        options={[
          { value: "realm", label: t("admin.users.realm_role"), description: t("admin.people.realm_role_hint") },
          { value: "client", label: t("admin.col.client"), description: t("admin.people.client_role_hint") },
          { value: "resource", label: t("admin.col.resource"), description: t("admin.people.resource_role_hint") },
        ]}
      />
      <div className="gh-admin-filter">
        <div className="gh-admin-field">
          <label htmlFor="gh-admin-people-role">{t("admin.col.role")}</label>
          <input id="gh-admin-people-role" className="gh-input" list={kind === "realm" ? listId : undefined} value={role} onChange={(e) => setRole(e.target.value)} autoComplete="off" />
          {kind === "realm" && (
            <datalist id={listId}>
              {(roles.data ?? []).map((r) => (
                <option key={r} value={r} />
              ))}
            </datalist>
          )}
        </div>
        {kind === "client" && (
          <Select
            label={t("admin.col.client")}
            value={target}
            onChange={setTarget}
            options={[{ value: "", label: t("admin.people.choose_client") }, ...(clients.data ?? []).map((c) => ({ value: c.client_id, label: c.name && c.name !== c.client_id ? `${c.name} (${c.client_id})` : c.client_id }))]}
          />
        )}
        {kind === "resource" && (
          <Select
            label={t("admin.col.resource")}
            value={target}
            onChange={setTarget}
            options={[{ value: "", label: t("admin.people.choose_resource") }, ...(resources.data ?? []).map((r) => ({ value: r.name, label: r.name }))]}
          />
        )}
        <Button type="submit" variant="primary" busy={act.busy} disabled={!role.trim() || (kind !== "realm" && !target)}>
          {t("admin.people.assign")}
        </Button>
      </div>
      <ActionError err={act.err} />
    </form>
  );
}

/** Attributes: a typed form from the realm's definitions (admins edit; others read). */
export function UserAttributes({ id }: { id: string }) {
  const { t } = useUI();
  const { api: admin, can } = useConsole();
  const api = usePeopleApi();
  const defs = useLoad(() => api.attributeDefs().then((r) => r.attributes), []);
  const vals = useLoad(() => admin.attributes(id).then((r) => r.attributes ?? {}), [id]);
  const [form, setForm] = useState<Record<string, AttrInput>>({});
  const [bad, setBad] = useState<Record<string, string>>({});
  const act = useAsyncAction();
  const initial = useMemo(() => {
    const o: Record<string, AttrInput> = {};
    for (const d of defs.data ?? []) o[d.name] = attrInput(d.type, vals.data?.[d.name]);
    return o;
  }, [defs.data, vals.data]);
  useEffect(() => setForm(initial), [initial]);
  if (!defs.data || !vals.data) return <Pending err={defs.err ?? vals.err} onRetry={() => (defs.reload(), vals.reload())} />;
  if (defs.data.length === 0) return <EmptyState title={t("admin.people.no_attribute_defs")} body={t("admin.people.no_attribute_defs_body")} />;
  const edit = can("admin");
  const changed = defs.data.filter((d) => !sameInput(form[d.name] ?? "", initial[d.name] ?? ""));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const out: Record<string, string | number | boolean | string[] | null> = {};
    const errs: Record<string, string> = {};
    for (const d of changed) {
      const v = attrValue(d.type, form[d.name]);
      if (v === "invalid") errs[d.name] = t("admin.people.not_a_number");
      else out[d.name] = v;
    }
    setBad(errs);
    if (Object.keys(errs).length) return;
    act.run(() => api.setAttributes(id, out), { success: t("admin.people.attributes_saved"), then: vals.reload });
  };
  const set = (n: string, v: AttrInput) => setForm((f) => ({ ...f, [n]: v }));
  const extra = Object.keys(vals.data).filter((k) => !defs.data!.some((d) => d.name === k));
  return (
    <Panel title={t("admin.users.attributes")} note={edit ? t("admin.people.admins_edit") : undefined}>
      <form className="gh-admin-people-stack gh-admin-people-form" onSubmit={submit}>
        {defs.data.map((d) => (
          <AttributeField key={d.name} def={d} value={form[d.name] ?? attrInput(d.type, undefined)} onChange={(v) => set(d.name, v)} error={bad[d.name]} readOnly={!edit} />
        ))}
        {extra.length > 0 && (
          <Facts items={extra.map((k) => ({ label: k, value: JSON.stringify(vals.data![k]), mono: true }))} />
        )}
        <ActionError err={act.err} />
        {edit && (
          <div className="gh-admin-people-actions">
            <Button type="submit" variant="primary" busy={act.busy} disabled={changed.length === 0}>
              {t("admin.save")}
            </Button>
          </div>
        )}
      </form>
    </Panel>
  );
}

function AttributeField({ def, value, onChange, error, readOnly }: { def: AttributeDef; value: AttrInput; onChange: (v: AttrInput) => void; error?: string; readOnly: boolean }) {
  const { t } = useUI();
  const label = def.label || def.name;
  const notes = [def.description, def.user_editable ? t("admin.people.user_editable") : "", def.required_at_signup ? t("admin.people.required_at_signup") : ""].filter(Boolean).join(" · ");
  switch (def.type) {
    case "bool":
      return <Toggle label={label} description={notes || undefined} checked={value === true} onChange={onChange} disabled={readOnly} />;
    case "string_list":
      return (
        <ChipsField
          label={label}
          values={Array.isArray(value) ? value : []}
          onChange={onChange}
          hint={[notes, def.max_items ? t("admin.people.max_items", { n: String(def.max_items) }) : ""].filter(Boolean).join(" · ") || undefined}
          disabled={readOnly}
          error={error}
        />
      );
    default:
      return (
        <Field
          label={label}
          type={def.type === "int" ? "number" : "text"}
          value={typeof value === "string" ? value : ""}
          onChange={onChange}
          maxLength={def.max_length || undefined}
          mono={!!def.pattern}
          hint={notes || undefined}
          error={error}
          readOnly={readOnly}
        />
      );
  }
}

/** Activity: the audit log about this user, newest first, a page at a time. */
export function UserActivity({ id }: { id: string }) {
  const { t, fmt } = useUI();
  const api = usePeopleApi();
  const list = useList<AuditEvent, { user: string }>({
    filters: { user: id },
    limit: 25,
    load: async ({ cursor, filters, limit }) => {
      const p = await api.audit({ user_id: filters.user, before: cursor ? Number(cursor) : undefined, limit });
      return { items: p.events, next: p.next_before ? String(p.next_before) : undefined };
    },
  });
  const cols: Column<AuditEvent>[] = [
    { key: "time", header: t("admin.col.time"), cell: (e) => fmt.dateTime(e.ts), width: "m" },
    { key: "event", header: t("admin.col.event"), cell: (e) => <span className="gh-admin-mono">{e.event}</span>, width: "m" },
    { key: "client", header: t("admin.col.client"), cell: (e) => e.client_id || "—", hideOnPhone: true },
    { key: "ip", header: t("admin.people.ip"), cell: (e) => (e.ip ? <span className="gh-admin-mono">{e.ip}</span> : "—"), width: "s", hideOnPhone: true },
    { key: "detail", header: t("admin.col.detail"), cell: (e) => <Detail detail={e.detail} />, hideOnPhone: true },
  ];
  return (
    <>
      <Panel title={t("admin.people.tab.activity")} flush actions={<ButtonLink small href={linkWith({ user_id: id }, "audit")}>{t("admin.people.open_audit")}</ButtonLink>}>
        {!list.ready ? (
          <Pending err={list.err} onRetry={list.reload} />
        ) : (
          <DataTable caption={t("admin.people.tab.activity")} columns={cols} rows={list.items} rowKey={(e) => String(e.id)} empty={<EmptyState title={t("admin.people.no_activity")} />} />
        )}
      </Panel>
      <Pager {...list.pager} />
    </>
  );
}

/** An audit event's detail as short key: value pairs. */
function Detail({ detail }: { detail?: Record<string, unknown> }) {
  if (!detail) return <span className="gh-admin-muted">—</span>;
  const parts = Object.entries(detail).map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`);
  return <span className="gh-admin-people-detail">{parts.join(" · ")}</span>;
}
