import { useEffect, useState } from "react";
import { useUI } from "../App";
import { api, ApiError, go, type Account, type AccountOrgs, type OrgMembership, type OrgPanel } from "../api";
import { Alert, Btn, ConfirmButton, errorCode, Field, Form, Item, List, Muted, Pill, Pills, Section, SelectField, SubHeading, WhenIn } from "../ui";
import { AttributeInputs, attributeDrafts, attributeValues } from "../attributes";

/** The user's own custom attributes (those the realm lets users edit). */
export function AccountAttributes({ data, reload }: { data: Account; reload: () => Promise<void> }) {
  const { t } = useUI();
  const [drafts, setDrafts] = useState(() => attributeDrafts(data.attributes));
  const [note, setNote] = useState<string>();
  if (data.attributes.length === 0) return null;
  return (
    <Section title={t("account.attributes")}>
      <Alert code={note} kind="info" />
      <Form
        submit={t("account.save")}
        onSubmit={async () => {
          setNote(undefined);
          await api.patch("/api/v1/account/attributes", data.csrf, { attributes: attributeValues(data.attributes, drafts) });
          setNote("account.saved");
          await reload();
        }}
      >
        <AttributeInputs fields={data.attributes} drafts={drafts} onChange={setDrafts} />
      </Form>
    </Section>
  );
}

/** A membership's roles in words: the base role, then custom ones. */
function useRoleName() {
  const { t } = useUI();
  return (role: string) => {
    const k = `org.role.${role}`;
    return t(k) === k ? role : t(k);
  };
}

/** The organization panel: memberships, invitations, and managing the ones the user runs. */
export function Organizations({ data }: { data: Account }) {
  const { t } = useUI();
  const roleName = useRoleName();
  const [orgs, setOrgs] = useState<AccountOrgs>();
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string>();
  const load = () => api.get<AccountOrgs>("/api/v1/account/organizations").then(setOrgs, (e) => setErr(errorCode(e)));
  useEffect(() => {
    if (data.organizations) load();
  }, []);
  if (!data.organizations || !orgs) return err ? <Alert code={err} /> : null;
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setErr(undefined);
    try {
      await fn();
    } catch (e) {
      if (e instanceof ApiError && e.code === "reauth_required" && e.loginUrl) return go(e.loginUrl);
      setErr(errorCode(e));
    } finally {
      await load();
      setBusy(false);
    }
  };
  const roles = (m: { role: string; roles: string[] }) => [m.role, ...m.roles].map(roleName);
  return (
    <Section title={t("account.organizations")}>
      <Alert code={err} />
      {orgs.invitations.length > 0 && (
        <>
          <SubHeading>{t("account.org_invitations")}</SubHeading>
          <List>
            {orgs.invitations.map((inv) => (
              <Item
                key={inv.id}
                title={inv.organization.name}
                pills={<Pills items={roles(inv)} />}
                actions={
                  <>
                    <Btn
                      small
                      tone="primary"
                      disabled={busy}
                      onClick={() => run(() => api.post(`/api/v1/account/invitations/${encodeURIComponent(inv.id)}/accept`, data.csrf))}
                    >
                      {t("account.org_accept")}
                    </Btn>
                    <Btn small disabled={busy} onClick={() => run(() => api.del(`/api/v1/account/invitations/${encodeURIComponent(inv.id)}`, data.csrf))}>
                      {t("account.org_decline")}
                    </Btn>
                  </>
                }
              />
            ))}
          </List>
        </>
      )}
      {orgs.memberships.length === 0 ? (
        <Muted>{t("account.org_empty")}</Muted>
      ) : (
        <List>
          {orgs.memberships.map((m) => (
            <Item
              key={m.organization.id}
              title={m.organization.name}
              pills={<Pills items={roles(m)} />}
              actions={
                <>
                  {m.manage && (
                    <Btn
                      small
                      aria-expanded={open === m.organization.id}
                      onClick={() => setOpen(open === m.organization.id ? undefined : m.organization.id)}
                    >
                      {t("account.org_manage")}
                    </Btn>
                  )}
                  <ConfirmButton
                    small
                    label={t("account.org_leave")}
                    title={t("account.org_leave_title", { org: m.organization.name })}
                    body={t("account.org_leave_body", { org: m.organization.name })}
                    disabled={busy}
                    onConfirm={() =>
                      run(() => api.del(`/api/v1/account/organizations/${encodeURIComponent(m.organization.id)}/members/${encodeURIComponent(data.user.id)}`, data.csrf))
                    }
                  />
                </>
              }
            />
          ))}
        </List>
      )}
      {orgs.memberships
        .filter((m) => m.manage && m.organization.id === open)
        .map((m) => (
          <ManageOrg key={m.organization.id} m={m} csrf={data.csrf} self={data.user.id} />
        ))}
    </Section>
  );
}

/** An organization's members and invitations, for its owners and admins. */
function ManageOrg({ m, csrf, self }: { m: OrgMembership; csrf: string; self: string }) {
  const { t } = useUI();
  const roleName = useRoleName();
  const [panel, setPanel] = useState<OrgPanel>();
  const [err, setErr] = useState<string>();
  const [note, setNote] = useState<string>();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const base = `/api/v1/account/organizations/${encodeURIComponent(m.organization.id)}`;
  const load = () => api.get<OrgPanel>(base).then(setPanel, (e) => setErr(errorCode(e)));
  useEffect(() => {
    load();
  }, []);
  const run = async (fn: () => Promise<unknown>) => {
    setErr(undefined);
    setNote(undefined);
    try {
      await fn();
    } catch (e) {
      setErr(errorCode(e));
    }
    await load();
  };
  // Owners make owners; admins manage admins and members.
  const baseRoles = m.role === "owner" ? ["owner", "admin", "member"] : ["admin", "member"];
  if (!panel) return err ? <Alert code={err} /> : null;
  return (
    <div className="gh-panel flex flex-col gap-4 rounded-xl border border-border bg-muted p-4">
      <SubHeading>{t("account.org_members", { org: m.organization.name })}</SubHeading>
      <Alert code={err} />
      <Alert code={note} kind="info" />
      <List>
        {panel.members.map((x) => {
          const locked = x.user.id === self || (x.role === "owner" && m.role !== "owner");
          const name = x.user.name || x.user.email || x.user.id;
          return (
            <Item
              key={x.user.id}
              title={<span title={name}>{name}</span>}
              pills={x.roles.length > 0 && <Pills items={x.roles.map(roleName)} />}
              meta={[x.user.name ? x.user.email : ""]}
              actions={
                <>
                  <SelectField
                    id={`f-org-member-${x.user.id}`}
                    ariaLabel={t("account.org_role")}
                    value={x.role}
                    disabled={locked}
                    onChange={(v) => run(() => api.put(`${base}/members/${encodeURIComponent(x.user.id)}`, csrf, { role: v, roles: x.roles }))}
                    options={(x.role === "owner" && m.role !== "owner" ? ["owner"] : baseRoles).map((r) => ({ value: r, label: roleName(r) }))}
                    small
                  />
                  {x.user.id !== self && (
                    <ConfirmButton
                      small
                      label={t("account.org_remove")}
                      title={t("account.org_remove_title", { name, org: m.organization.name })}
                      body={t("account.org_remove_body", { org: m.organization.name })}
                      disabled={x.role === "owner" && m.role !== "owner"}
                      onConfirm={() => run(() => api.del(`${base}/members/${encodeURIComponent(x.user.id)}`, csrf))}
                    />
                  )}
                </>
              }
            />
          );
        })}
        {panel.invitations.map((inv) => (
          <Item
            key={inv.id}
            title={<span title={inv.email}>{inv.email}</span>}
            pills={
              <>
                <Pill tone="info">{t("account.org_pending")}</Pill>
                <Pills items={[inv.role, ...inv.roles].map(roleName)} />
              </>
            }
            meta={[<WhenIn text={t("account.org_expires", { when: WhenIn.mark })} unix={inv.expires_at} />]}
            actions={
              <Btn small onClick={() => run(() => api.del(`${base}/invitations/${encodeURIComponent(inv.id)}`, csrf))}>
                {t("account.org_revoke")}
              </Btn>
            }
          />
        ))}
      </List>
      <Form
        submit={t("account.org_invite")}
        onSubmit={async () => {
          setNote(undefined);
          await api.post(`${base}/invitations`, csrf, { email, role, roles: [] });
          setNote(t("account.org_invited", { email }));
          setEmail("");
          await load();
        }}
      >
        <Field label={t("account.org_invite_email")} type="email" value={email} onChange={setEmail} autoComplete="off" inputMode="email" />
        <SelectField
          id={`f-org-role-${m.organization.id}`}
          label={t("account.org_role")}
          value={role}
          onChange={setRole}
          options={baseRoles.map((r) => ({ value: r, label: roleName(r) }))}
        />
      </Form>
    </div>
  );
}
