import { useState, type FormEvent } from "react";
import { useUI } from "../App";
import { go } from "../api";
import type { Attributes, Entity, Invitation } from "./adminApi";
import { ActionError, Input, link, Panel, Pending, Table, useAction, useConsole, useLoad } from "./Console";
import { Badge, Button, PageHeader, TypedConfirmDialog } from "./components";
import { usePage } from "./context";

/** Users: search, and invite. */
export function Users() {
  const { t, fmt } = useUI();
  const { api, can } = useConsole();
  const [text, setText] = useState("");
  const [search, setSearch] = useState("");
  const { data, err } = useLoad(() => api.users(search), [search]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setSearch(text.trim());
  };
  return (
    <>
      <PageHeader title={t("admin.nav.users")} />
      <form className="gh-admin-filter" onSubmit={submit}>
        <Input label={t("admin.users.search")} value={text} onChange={setText} type="search" />
        <button className="gh-button" type="submit">
          {t("admin.search")}
        </button>
      </form>
      {!data ? (
        <Pending err={err} />
      ) : (
        <Table
          head={[t("admin.col.email"), t("admin.col.name"), t("admin.col.provider"), t("admin.col.last_login"), t("admin.col.status")]}
          rows={data.users.map((u) => [
            <a href={link("users", u.id)}>{u.email || u.id}</a>,
            u.name ?? "",
            u.upstream,
            fmt.date(u.last_login_at),
            u.disabled ? <span className="gh-badge gh-badge-danger">{t("admin.users.disabled")}</span> : "",
          ])}
          empty={t("admin.users.none")}
        />
      )}
      {can("operator") && <InviteUser />}
    </>
  );
}

function InviteUser() {
  const { t } = useUI();
  const { api } = useConsole();
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [done, setDone] = useState<Invitation>();
  const { busy, err, run } = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      setDone(await api.invite(email.trim(), name.trim()));
      setEmail("");
      setName("");
    });
  };
  return (
    <Panel title={t("admin.users.invite")}>
      <form className="gh-admin-filter" onSubmit={submit}>
        <Input label={t("admin.col.email")} value={email} onChange={setEmail} type="email" required />
        <Input label={t("admin.col.name")} value={name} onChange={setName} />
        <button className="gh-button gh-button-primary" type="submit" disabled={busy}>
          {t("admin.users.invite_send")}
        </button>
      </form>
      <ActionError err={err} />
      {done && (
        <div className="gh-alert gh-alert-info" role="status">
          <p>{t(done.emailed ? "admin.users.invited_emailed" : "admin.users.invited", { email: done.user.email ?? "" })}</p>
          <p className="gh-admin-mono gh-small">{done.link}</p>
        </div>
      )}
    </Panel>
  );
}

/** One user: what they are, and what operators and admins may do about them. */
export function UserDetail({ id }: { id: string }) {
  const { t, fmt } = useUI();
  const { api, can, session } = useConsole();
  const { data, err, reload } = useLoad(() => api.user(id));
  const act = useAction();
  const [link_, setLink] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const title = data ? data.user.name || data.user.email || data.user.id : id;
  usePage({ title, crumbs: [{ label: t("admin.nav.users"), href: link("users") }, { label: title }] });
  if (!data) return <Pending err={err} />;
  const u = data.user;
  const doit = (f: () => Promise<unknown>, msg?: string) =>
    act.run(async () => {
      setNotice(undefined);
      await f();
      if (msg) setNotice(msg);
      await reload();
    });
  return (
    <>
      <PageHeader avatar={u.name || u.email || u.id} title={u.name || u.email || u.id} subtitle={u.name ? u.email : undefined} badges={u.disabled ? <Badge tone="danger">{t("admin.users.disabled")}</Badge> : <Badge tone="success">{t("admin.users.active")}</Badge>} />
      <dl className="gh-admin-facts">
        <dt>{t("admin.col.email")}</dt>
        <dd>
          {u.email ?? "—"} {u.email && !u.email_verified && <span className="gh-badge">{t("admin.users.unverified")}</span>}
        </dd>
        <dt>{t("admin.col.id")}</dt>
        <dd className="gh-admin-mono">{u.id}</dd>
        <dt>{t("admin.col.provider")}</dt>
        <dd>{u.upstream}</dd>
        <dt>{t("admin.col.created")}</dt>
        <dd>{fmt.dateTime(u.created_at)}</dd>
        <dt>{t("admin.col.last_login")}</dt>
        <dd>{fmt.date(u.last_login_at)}</dd>
        <dt>{t("admin.col.status")}</dt>
        <dd>{u.disabled ? <span className="gh-badge gh-badge-danger">{t("admin.users.disabled")}</span> : t("admin.users.active")}</dd>
        {data.console && (
          <>
            <dt>{t("admin.users.console")}</dt>
            <dd>{t(`admin.level.${data.console}`)}</dd>
          </>
        )}
      </dl>
      <ActionError err={act.err} />
      {notice && (
        <p className="gh-alert gh-alert-info" role="status">
          {notice}
        </p>
      )}
      {link_ && (
        <div className="gh-alert gh-alert-info" role="status">
          <p>{t("admin.users.reset_link_made")}</p>
          <p className="gh-admin-mono gh-small">{link_}</p>
        </div>
      )}
      {can("operator") && (
        <div className="gh-actions gh-admin-toolbar">
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => doit(() => api.setDisabled(u.id, !u.disabled))}>
            {t(u.disabled ? "admin.users.enable" : "admin.users.disable")}
          </button>
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => doit(() => api.unlock(u.id), t("admin.users.unlocked"))}>
            {t("admin.users.unlock")}
          </button>
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => doit(() => api.resetMFA(u.id), t("admin.users.mfa_reset"))}>
            {t("admin.users.reset_mfa")}
          </button>
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => act.run(async () => setLink((await api.resetLink(u.id)).link))}>
            {t("admin.users.reset_link")}
          </button>
        </div>
      )}
      {session.impersonate && u.id !== session.user.id && !u.disabled && <Impersonate id={u.id} />}

      <Panel title={t("admin.users.sessions")}>
        <Table
          head={[t("admin.col.started"), t("admin.col.last_seen"), t("admin.col.provider"), t("admin.col.device"), ""]}
          rows={data.sessions.map((s) => [
            fmt.dateTime(s.created_at),
            fmt.dateTime(s.last_seen_at),
            s.impersonator_id ? t("admin.users.impersonated_by", { admin: s.impersonator_id }) : s.upstream,
            <span className="gh-small">
              {s.user_agent} · {s.ip}
            </span>,
            can("operator") ? (
              <button className="gh-button gh-button-small gh-button-danger" disabled={act.busy} onClick={() => doit(() => api.revokeSession(u.id, s.id))}>
                {t("admin.revoke")}
              </button>
            ) : (
              ""
            ),
          ])}
        />
      </Panel>
      <Panel title={t("admin.users.grants")}>
        <Table
          head={[t("admin.col.client"), t("admin.col.resource"), t("admin.col.scopes"), t("admin.col.last_used"), ""]}
          rows={data.grants.map((g) => [
            g.client_id,
            g.resource,
            g.scopes.join(" "),
            fmt.dateTime(g.last_used_at),
            can("operator") ? (
              <button className="gh-button gh-button-small gh-button-danger" disabled={act.busy} onClick={() => doit(() => api.revokeGrant(g.id))}>
                {t("admin.revoke")}
              </button>
            ) : (
              ""
            ),
          ])}
        />
      </Panel>
      <Access id={u.id} />
      <UserAttributes id={u.id} />
      {can("admin") && <DeleteUser id={u.id} email={u.email ?? u.id} />}
    </>
  );
}

/** Signing in as the user, with a reason (it is audited, and the user is told). */
function Impersonate({ id }: { id: string }) {
  const { t } = useUI();
  const { api } = useConsole();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const { busy, err, run } = useAction();
  if (!open) {
    return (
      <p>
        <button className="gh-button gh-button-small" onClick={() => setOpen(true)}>
          {t("admin.impersonate.start")}
        </button>
      </p>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => go((await api.impersonate(id, reason.trim())).redirect));
  };
  return (
    <Panel title={t("admin.impersonate.start")}>
      <p className="gh-muted">{t("admin.impersonate.body")}</p>
      <form className="gh-form" onSubmit={submit}>
        <div className="gh-field">
          <label htmlFor="a-reason">{t("admin.impersonate.reason")}</label>
          <textarea id="a-reason" className="gh-input" value={reason} minLength={10} maxLength={500} required onChange={(e) => setReason(e.target.value)} />
        </div>
        <ActionError err={err} />
        <div className="gh-actions">
          <button className="gh-button" type="button" onClick={() => setOpen(false)}>
            {t("admin.cancel")}
          </button>
          <button className="gh-button gh-button-primary" type="submit" disabled={busy || reason.trim().length < 10}>
            {t("admin.impersonate.go")}
          </button>
        </div>
      </form>
    </Panel>
  );
}

/** Groups and roles: what the user has, and (for admins) assigning roles and groups. */
function Access({ id }: { id: string }) {
  const { t } = useUI();
  const { api, can } = useConsole();
  const access = useLoad(() => api.access(id));
  const roles = useLoad(() => api.roles().then((r): Entity[] => r.roles));
  const groups = useLoad(() => api.groups().then((g) => g.groups));
  const act = useAction();
  const [role, setRole] = useState("");
  const [client, setClient] = useState("");
  const [group, setGroup] = useState("");
  if (!access.data) return <Pending err={access.err} />;
  const a = access.data;
  const dbGroups = (groups.data ?? []).filter((g) => g.source === "database");
  const doit = (f: () => Promise<unknown>) => act.run(async () => (await f(), await access.reload()));
  return (
    <Panel title={t("admin.users.access")}>
      <ActionError err={act.err} />
      <h3>{t("admin.nav.groups")}</h3>
      {a.groups.length === 0 ? (
        <p className="gh-muted">{t("admin.none")}</p>
      ) : (
        <ul className="gh-admin-taglist">
          {a.groups.map((g) => (
            <li key={g}>
              <a href={link("groups", g)}>{g}</a>
              {can("operator") && dbGroups.some((d) => d.name === g) && (
                <button className="gh-link gh-small" disabled={act.busy} onClick={() => doit(() => api.removeMember(g, id))} aria-label={t("admin.remove_named", { name: g })}>
                  ×
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {can("operator") && dbGroups.length > 0 && (
        <div className="gh-admin-filter">
          <select className="gh-select" value={group} onChange={(e) => setGroup(e.target.value)} aria-label={t("admin.users.add_group")}>
            <option value="">{t("admin.users.add_group")}</option>
            {dbGroups
              .filter((g) => !a.groups.includes(g.name))
              .map((g) => (
                <option key={g.name} value={g.name}>
                  {g.path || g.name}
                </option>
              ))}
          </select>
          <button className="gh-button gh-button-small" disabled={!group || act.busy} onClick={() => doit(async () => (await api.addMember(group, id), setGroup("")))}>
            {t("admin.add")}
          </button>
        </div>
      )}
      <h3>{t("admin.nav.roles")}</h3>
      <Table
        head={[t("admin.col.role"), t("admin.col.audience"), ""]}
        rows={a.assigned.map((r) => [
          r.role,
          r.target ? audience(r.target).join("") : t("admin.users.realm_role"),
          can("admin") ? (
            <button
              className="gh-button gh-button-small gh-button-danger"
              disabled={act.busy}
              onClick={() => doit(() => api.unassignRole(id, r.role, ...audience(r.target)))}
            >
              {t("admin.remove")}
            </button>
          ) : (
            ""
          ),
        ])}
      />
      <p className="gh-small gh-muted">
        {t("admin.users.effective")} {a.roles.length ? a.roles.join(", ") : "—"}
        {a.clients.map((c) => ` · ${c.client_id || c.resource}: ${c.roles.join(", ") || "—"}`).join("")}
      </p>
      {can("admin") && (
        <div className="gh-admin-filter">
          <div className="gh-field">
            <label htmlFor="a-role">{t("admin.users.assign_role")}</label>
            <input id="a-role" className="gh-input" list="a-roles" value={role} onChange={(e) => setRole(e.target.value)} />
            <datalist id="a-roles">
              {(roles.data ?? []).map((r) => (
                <option key={r.name} value={r.name} />
              ))}
            </datalist>
          </div>
          <Input label={t("admin.users.role_audience")} value={client} onChange={setClient} />
          <button
            className="gh-button gh-button-small"
            disabled={!role || act.busy}
            onClick={() => doit(() => (client.includes("://") ? api.assignRole(id, role.trim(), "", client.trim()) : api.assignRole(id, role.trim(), client.trim())))}
          >
            {t("admin.add")}
          </button>
        </div>
      )}
    </Panel>
  );
}

/** A role assignment's target ("", "client:<id>" or "resource:<url>") as the API's client_id and resource. */
function audience(target?: string): [string, string] {
  if (target?.startsWith("client:")) return [target.slice(7), ""];
  if (target?.startsWith("resource:")) return ["", target.slice(9)];
  return ["", ""];
}

/** Custom attributes, as JSON (their names and types are the realm's configuration). */
function UserAttributes({ id }: { id: string }) {
  const { t } = useUI();
  const { api, can } = useConsole();
  const [text, setText] = useState<string>();
  const { data, err, reload } = useLoad(() =>
    api.attributes(id).then((a) => {
      setText(JSON.stringify(a.attributes ?? {}, null, 2));
      return a;
    }),
  );
  const act = useAction();
  const [bad, setBad] = useState(false);
  if (!data) return <Pending err={err} />;
  const save = () => {
    let parsed: Attributes;
    try {
      parsed = JSON.parse(text ?? "{}") as Attributes;
    } catch {
      setBad(true);
      return;
    }
    setBad(false);
    act.run(async () => (await api.setAttributes(id, parsed), await reload()));
  };
  return (
    <Panel title={t("admin.users.attributes")}>
      <textarea className="gh-input gh-admin-code" rows={6} value={text} readOnly={!can("admin")} onChange={(e) => setText(e.target.value)} aria-label={t("admin.users.attributes")} />
      {bad && (
        <p className="gh-alert gh-alert-error" role="alert">
          {t("admin.invalid_json")}
        </p>
      )}
      <ActionError err={act.err} />
      {can("admin") && (
        <div className="gh-actions">
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={save}>
            {t("admin.save")}
          </button>
        </div>
      )}
    </Panel>
  );
}

function DeleteUser({ id, email }: { id: string; email: string }) {
  const { t } = useUI();
  const { api } = useConsole();
  const [open, setOpen] = useState(false);
  return (
    <Panel title={t("admin.users.delete")} actions={<Button variant="danger" onClick={() => setOpen(true)}>{t("admin.users.delete")}</Button>}>
      <p className="gh-admin-muted">{t("admin.users.delete_body", { email })}</p>
      <TypedConfirmDialog
        open={open}
        onClose={() => setOpen(false)}
        title={t("admin.users.delete")}
        body={t("admin.users.delete_body", { email })}
        expected={email}
        confirmLabel={t("admin.users.delete")}
        onConfirm={async () => {
          await api.deleteUser(id);
          window.location.hash = link("users");
        }}
      />
    </Panel>
  );
}
