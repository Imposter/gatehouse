import { useEffect, useState } from "react";
import { useUI } from "../App";
import { api, ApiError, go, type Account, type AccountOrgs, type OrgMembership, type OrgPanel } from "../api";
import { Alert, errorCode, Field, Form } from "../ui";
import { AttributeInputs, attributeDrafts, attributeValues } from "../attributes";
import { Section } from "./Security";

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
  const roles = (m: { role: string; roles: string[] }) => [m.role, ...m.roles].map(roleName).join(", ");
  return (
    <Section title={t("account.organizations")}>
      <Alert code={err} />
      {orgs.invitations.length > 0 && (
        <>
          <h3>{t("account.org_invitations")}</h3>
          <ul className="gh-list">
            {orgs.invitations.map((inv) => (
              <li key={inv.id}>
                <div className="gh-strong">{t("account.org_invitation", { org: inv.organization.name, role: roles(inv) })}</div>
                <div className="gh-actions">
                  <button
                    className="gh-button gh-button-small gh-button-secondary"
                    disabled={busy}
                    onClick={() => run(() => api.del(`/api/v1/account/invitations/${encodeURIComponent(inv.id)}`, data.csrf))}
                  >
                    {t("account.org_decline")}
                  </button>
                  <button
                    className="gh-button gh-button-small gh-button-primary"
                    disabled={busy}
                    onClick={() => run(() => api.post(`/api/v1/account/invitations/${encodeURIComponent(inv.id)}/accept`, data.csrf))}
                  >
                    {t("account.org_accept")}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      {orgs.memberships.length === 0 ? (
        <p className="gh-muted">{t("account.org_empty")}</p>
      ) : (
        <ul className="gh-list">
          {orgs.memberships.map((m) => (
            <li key={m.organization.id}>
              <div>
                <div className="gh-strong">{m.organization.name}</div>
                <div className="gh-muted gh-small">{roles(m)}</div>
              </div>
              <div className="gh-actions">
                {m.manage && (
                  <button
                    className="gh-button gh-button-small gh-button-secondary"
                    aria-expanded={open === m.organization.id}
                    onClick={() => setOpen(open === m.organization.id ? undefined : m.organization.id)}
                  >
                    {t("account.org_manage")}
                  </button>
                )}
                <button
                  className="gh-button gh-button-small gh-button-danger"
                  disabled={busy}
                  onClick={() =>
                    run(() => api.del(`/api/v1/account/organizations/${encodeURIComponent(m.organization.id)}/members/${encodeURIComponent(data.user.id)}`, data.csrf))
                  }
                >
                  {t("account.org_leave")}
                </button>
              </div>
            </li>
          ))}
        </ul>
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
  const { t, fmt } = useUI();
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
    <div className="gh-section-body">
      <h3>{t("account.org_members", { org: m.organization.name })}</h3>
      <Alert code={err} />
      <Alert code={note} kind="info" />
      <ul className="gh-list">
        {panel.members.map((x) => (
          <li key={x.user.id}>
            <div>
              <div className="gh-strong">{x.user.name || x.user.email}</div>
              <div className="gh-muted gh-small">{[x.user.name ? x.user.email : "", ...x.roles.map(roleName)].filter(Boolean).join(" · ")}</div>
            </div>
            <div className="gh-actions">
              <select
                className="gh-select"
                aria-label={t("account.org_role")}
                value={x.role}
                disabled={x.user.id === self || (x.role === "owner" && m.role !== "owner")}
                onChange={(e) => run(() => api.put(`${base}/members/${encodeURIComponent(x.user.id)}`, csrf, { role: e.target.value, roles: x.roles }))}
              >
                {(x.role === "owner" && m.role !== "owner" ? ["owner"] : baseRoles).map((r) => (
                  <option key={r} value={r}>
                    {roleName(r)}
                  </option>
                ))}
              </select>
              {x.user.id !== self && (
                <button
                  className="gh-button gh-button-small gh-button-danger"
                  disabled={x.role === "owner" && m.role !== "owner"}
                  onClick={() => run(() => api.del(`${base}/members/${encodeURIComponent(x.user.id)}`, csrf))}
                >
                  {t("account.org_remove")}
                </button>
              )}
            </div>
          </li>
        ))}
        {panel.invitations.map((inv) => (
          <li key={inv.id}>
            <div>
              <div className="gh-strong">
                {inv.email}
                <span className="gh-badge">{t("account.org_pending")}</span>
              </div>
              <div className="gh-muted gh-small">
                {[inv.role, ...inv.roles].map(roleName).join(", ")} · {t("account.org_expires", { when: fmt.dateTime(inv.expires_at) })}
              </div>
            </div>
            <button className="gh-button gh-button-small gh-button-secondary" onClick={() => run(() => api.del(`${base}/invitations/${encodeURIComponent(inv.id)}`, csrf))}>
              {t("account.org_revoke")}
            </button>
          </li>
        ))}
      </ul>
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
        <div className="gh-field">
          <label htmlFor={`f-org-role-${m.organization.id}`}>{t("account.org_role")}</label>
          <select id={`f-org-role-${m.organization.id}`} className="gh-select" value={role} onChange={(e) => setRole(e.target.value)}>
            {baseRoles.map((r) => (
              <option key={r} value={r}>
                {roleName(r)}
              </option>
            ))}
          </select>
        </div>
      </Form>
    </div>
  );
}
