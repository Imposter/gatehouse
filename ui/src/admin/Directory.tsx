import { useState, type FormEvent } from "react";
import { useUI } from "../App";
import { ActionError, Input, link, Panel, Pending, SourceBadge, Table, useAction, useConsole, useLoad } from "./Console";
import { PageHeader } from "./components";
import { usePage } from "./context";

const splitList = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

/** Groups: the configuration's (members by rule) and the database's. */
export function Groups() {
  const { t } = useUI();
  const { api, can } = useConsole();
  const { data, err, reload } = useLoad(() => api.groups());
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [parent, setParent] = useState("");
  const act = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(async () => {
      await api.createGroup(name.trim(), desc.trim(), parent);
      setName("");
      setDesc("");
      setParent("");
      await reload();
    });
  };
  return (
    <>
      <PageHeader title={t("admin.nav.groups")} />
      {!data ? (
        <Pending err={err} />
      ) : (
        <Table
          head={[t("admin.col.name"), t("admin.col.path"), t("admin.col.description"), t("admin.col.source")]}
          rows={data.groups.map((g) => [<a href={link("groups", g.name)}>{g.name}</a>, g.path, g.description, <SourceBadge source={g.source} />])}
          empty={t("admin.groups.none")}
        />
      )}
      {can("admin") && (
        <Panel title={t("admin.groups.create")}>
          <form className="gh-admin-filter" onSubmit={submit}>
            <Input label={t("admin.col.name")} value={name} onChange={setName} required />
            <Input label={t("admin.col.description")} value={desc} onChange={setDesc} />
            <div className="gh-field">
              <label htmlFor="a-parent">{t("admin.groups.parent")}</label>
              <select id="a-parent" className="gh-select" value={parent} onChange={(e) => setParent(e.target.value)}>
                <option value="">—</option>
                {(data?.groups ?? [])
                  .filter((g) => g.source === "database")
                  .map((g) => (
                    <option key={g.name} value={g.name}>
                      {g.path || g.name}
                    </option>
                  ))}
              </select>
            </div>
            <button className="gh-button gh-button-primary" type="submit" disabled={act.busy}>
              {t("admin.create")}
            </button>
          </form>
          <ActionError err={act.err} />
        </Panel>
      )}
    </>
  );
}

export function GroupDetail({ name }: { name: string }) {
  const { t } = useUI();
  const { api, can } = useConsole();
  usePage({ title: name, crumbs: [{ label: t("admin.nav.groups"), href: link("groups") }, { label: name }] });
  const { data, err, reload } = useLoad(() =>
    api.group(name).then((g) => {
      setDesc(g.description);
      return g;
    }),
  );
  const [desc, setDesc] = useState("");
  const [user, setUser] = useState("");
  const act = useAction();
  if (!data) return <Pending err={err} />;
  const editable = data.source === "database";
  const doit = (f: () => Promise<unknown>) => act.run(async () => (await f(), await reload()));
  return (
    <>
      <PageHeader title={data.name} badges={<SourceBadge source={data.source} />} subtitle={data.path} />
      {!editable && <p className="gh-alert gh-alert-info">{t("admin.config_read_only")}</p>}
      <ActionError err={act.err} />
      {editable && can("admin") && (
        <div className="gh-admin-filter">
          <Input label={t("admin.col.description")} value={desc} onChange={setDesc} />
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => doit(() => api.updateGroup(name, desc))}>
            {t("admin.save")}
          </button>
        </div>
      )}
      <Panel title={t("admin.groups.members")}>
        <Table
          head={[t("admin.col.email"), t("admin.col.name"), ""]}
          rows={(data.members ?? []).map((m) => [
            <a href={link("users", m.id)}>{m.email || m.id}</a>,
            m.name ?? "",
            editable && can("operator") ? (
              <button className="gh-button gh-button-small gh-button-danger" disabled={act.busy} onClick={() => doit(() => api.removeMember(name, m.id))}>
                {t("admin.remove")}
              </button>
            ) : (
              ""
            ),
          ])}
        />
        {editable && can("operator") && (
          <div className="gh-admin-filter">
            <Input label={t("admin.groups.add_member")} value={user} onChange={setUser} placeholder={t("admin.col.id")} />
            <button className="gh-button gh-button-small" disabled={!user.trim() || act.busy} onClick={() => doit(async () => (await api.addMember(name, user.trim()), setUser("")))}>
              {t("admin.add")}
            </button>
          </div>
        )}
      </Panel>
      {editable && can("admin") && (
        <p>
          <button
            className="gh-button gh-button-danger"
            disabled={act.busy}
            onClick={() => act.run(async () => (await api.deleteGroup(name), (window.location.hash = link("groups"))))}
          >
            {t("admin.groups.delete")}
          </button>
        </p>
      )}
    </>
  );
}

/** Organizations. */
export function Orgs() {
  const { t, fmt } = useUI();
  const { api, can } = useConsole();
  const { data, err, reload } = useLoad(() => api.orgs());
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [domains, setDomains] = useState("");
  const act = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(async () => {
      await api.createOrg(name.trim(), slug.trim(), splitList(domains));
      setName("");
      setSlug("");
      setDomains("");
      await reload();
    });
  };
  return (
    <>
      <PageHeader title={t("admin.nav.organizations")} />
      {!data ? (
        <Pending err={err} />
      ) : (
        <Table
          head={[t("admin.col.name"), t("admin.col.slug"), t("admin.col.domains"), t("admin.col.created")]}
          rows={data.organizations.map((o) => [<a href={link("organizations", o.id)}>{o.name}</a>, o.slug, (o.domains ?? []).join(", "), fmt.date(o.created_at)])}
          empty={t("admin.orgs.none")}
        />
      )}
      {can("admin") && (
        <Panel title={t("admin.orgs.create")}>
          <form className="gh-admin-filter" onSubmit={submit}>
            <Input label={t("admin.col.name")} value={name} onChange={setName} required />
            <Input label={t("admin.col.slug")} value={slug} onChange={setSlug} />
            <Input label={t("admin.col.domains")} value={domains} onChange={setDomains} />
            <button className="gh-button gh-button-primary" type="submit" disabled={act.busy}>
              {t("admin.create")}
            </button>
          </form>
          <ActionError err={act.err} />
        </Panel>
      )}
    </>
  );
}

const orgRoles = ["owner", "admin", "member"];

export function OrgDetail({ id }: { id: string }) {
  const { t, fmt } = useUI();
  const { api, can } = useConsole();
  const { data, err, reload } = useLoad(() =>
    api.org(id).then((o) => {
      setName(o.name);
      setDomains((o.domains ?? []).join(", "));
      return o;
    }),
  );
  const [name, setName] = useState("");
  const [domains, setDomains] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const act = useAction();
  const title = data?.name ?? id;
  usePage({ title, crumbs: [{ label: t("admin.nav.organizations"), href: link("organizations") }, { label: title }] });
  if (!data) return <Pending err={err} />;
  const admin = can("admin");
  const doit = (f: () => Promise<unknown>) => act.run(async () => (await f(), await reload()));
  return (
    <>
      <PageHeader
        title={data.name}
        subtitle={
          <span className="gh-admin-mono">
            {data.slug} · {data.id}
          </span>
        }
      />
      <ActionError err={act.err} />
      {admin && (
        <div className="gh-admin-filter">
          <Input label={t("admin.col.name")} value={name} onChange={setName} />
          <Input label={t("admin.col.domains")} value={domains} onChange={setDomains} />
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => doit(() => api.updateOrg(id, name.trim(), splitList(domains)))}>
            {t("admin.save")}
          </button>
        </div>
      )}
      <Panel title={t("admin.orgs.members")}>
        <Table
          head={[t("admin.col.email"), t("admin.col.role"), ""]}
          rows={data.members.map((m) => [
            <a href={link("users", m.user.id)}>{m.user.email || m.user.id}</a>,
            admin ? (
              <select className="gh-select" value={m.role} aria-label={t("admin.col.role")} onChange={(e) => doit(() => api.setOrgMember(id, m.user.id, e.target.value))}>
                {orgRoles.map((r) => (
                  <option key={r} value={r}>
                    {t(`org.role.${r}`)}
                  </option>
                ))}
              </select>
            ) : (
              t(`org.role.${m.role}`)
            ),
            admin ? (
              <button className="gh-button gh-button-small gh-button-danger" disabled={act.busy} onClick={() => doit(() => api.removeOrgMember(id, m.user.id))}>
                {t("admin.remove")}
              </button>
            ) : (
              ""
            ),
          ])}
        />
      </Panel>
      <Panel title={t("admin.orgs.invitations")}>
        <Table
          head={[t("admin.col.email"), t("admin.col.role"), t("admin.col.expires"), ""]}
          rows={data.invitations.map((i) => [
            i.email,
            t(`org.role.${i.role}`),
            fmt.dateTime(i.expires_at),
            admin ? (
              <button className="gh-button gh-button-small gh-button-danger" disabled={act.busy} onClick={() => doit(() => api.revokeOrgInvite(id, i.id))}>
                {t("admin.revoke")}
              </button>
            ) : (
              ""
            ),
          ])}
        />
        {admin && (
          <div className="gh-admin-filter">
            <Input label={t("admin.col.email")} value={email} onChange={setEmail} type="email" />
            <select className="gh-select" value={role} aria-label={t("admin.col.role")} onChange={(e) => setRole(e.target.value)}>
              {orgRoles.map((r) => (
                <option key={r} value={r}>
                  {t(`org.role.${r}`)}
                </option>
              ))}
            </select>
            <button className="gh-button gh-button-small" disabled={!email.trim() || act.busy} onClick={() => doit(async () => (await api.inviteToOrg(id, email.trim(), role), setEmail("")))}>
              {t("admin.orgs.invite")}
            </button>
          </div>
        )}
      </Panel>
      {admin && (
        <p>
          <button
            className="gh-button gh-button-danger"
            disabled={act.busy}
            onClick={() => act.run(async () => (await api.deleteOrg(id), (window.location.hash = link("organizations"))))}
          >
            {t("admin.orgs.delete")}
          </button>
        </p>
      )}
    </>
  );
}
