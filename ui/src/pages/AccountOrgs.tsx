import { useEffect, useState } from "react";
import { Building2 } from "lucide-react";
import { useUI } from "../App";
import { api, ApiError, go, type Account, type AccountOrgs, type AttributeValue, type OrgMembership, type OrgPanel } from "../api";
import { Alert, Btn, ConfirmButton, errorCode, Field, Form, Item, List, Muted, Pill, Pills, Section, SelectField, SubHeading, WhenIn } from "../ui";
import { AttributeInputs, attributeDrafts, attributeValues, type AttributeDrafts } from "../attributes";
import { DialogCancel, FormDialog, Group, Row, RowBtn, rowButton, RowIcon, Rows } from "./AccountParts";

/** The user's own custom attributes (those the realm lets users edit), as a form: the required-actions page. */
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

/** The same, on the account page: each value in a row, and one dialog to change them. */
export function AttributesGroup({ data, reload }: { data: Account; reload: () => Promise<void> }) {
  const { t } = useUI();
  const [drafts, setDrafts] = useState<AttributeDrafts>();
  if (data.attributes.length === 0) return null;
  const shown = (v: AttributeValue | undefined) => {
    if (typeof v === "boolean") return t(v ? "account.totp_on" : "account.totp_off");
    return (Array.isArray(v) ? v.join(", ") : String(v ?? "")) || t("account.not_set");
  };
  return (
    <Group
      title={t("account.attributes")}
      aside={
        <RowBtn of={t("account.attributes")} onClick={() => setDrafts(attributeDrafts(data.attributes))}>
          {t("account.edit")}
        </RowBtn>
      }
    >
      <Rows>
        {data.attributes.map((f) => (
          <Row key={f.name} label={f.label} title={shown(f.value)} />
        ))}
      </Rows>
      {drafts && (
        <FormDialog title={t("account.attributes")} onClose={() => setDrafts(undefined)}>
          <Form
            submit={t("account.save")}
            secondary={<DialogCancel />}
            onSubmit={async () => {
              await api.patch("/api/v1/account/attributes", data.csrf, { attributes: attributeValues(data.attributes, drafts) });
              await reload();
              setDrafts(undefined);
            }}
          >
            <AttributeInputs fields={data.attributes} drafts={drafts} onChange={setDrafts} />
          </Form>
        </FormDialog>
      )}
    </Group>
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

interface OrgsProps {
  data: Account;
  orgs?: AccountOrgs;
  reload: () => Promise<void>;
}

/** Runs a change to the user's organizations, then loads them again. */
function useOrgAction(reload: () => Promise<void>) {
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setErr(undefined);
    try {
      await fn();
    } catch (e) {
      if (e instanceof ApiError && e.code === "reauth_required" && e.loginUrl) return go(e.loginUrl);
      setErr(errorCode(e));
    } finally {
      await reload();
      setBusy(false);
    }
  };
  return { err, busy, run };
}

/** Invitations to organizations, which wait for the user's answer. */
export function Invitations({ data, orgs, reload }: OrgsProps) {
  const { t } = useUI();
  const roleName = useRoleName();
  const { err, busy, run } = useOrgAction(reload);
  if (!orgs || (orgs.invitations.length === 0 && !err)) return null;
  return (
    <section aria-label={t("account.org_invitations")} className="gh-section flex flex-col gap-3">
      <Alert code={err} />
      {orgs.invitations.map((inv) => (
        <div key={inv.id} className="gh-waiting flex flex-wrap items-center gap-x-4 gap-y-3 rounded-xl border border-primary bg-card px-4 py-4 shadow-panel sm:px-5">
          <div className="min-w-0 flex-1 basis-60">
            <div className="gh-strong font-semibold break-words">
              {t("account.org_invitation", { org: inv.organization.name, role: [inv.role, ...inv.roles].map(roleName).join(", ") })}
            </div>
            <div className="text-sm text-muted-foreground">
              <WhenIn text={t("account.org_expires", { when: WhenIn.mark })} unix={inv.expires_at} />
            </div>
          </div>
          <div className="gh-actions flex gap-2">
            <Btn disabled={busy} onClick={() => run(() => api.del(`/api/v1/account/invitations/${encodeURIComponent(inv.id)}`, data.csrf))}>
              {t("account.org_decline")}
            </Btn>
            <Btn tone="primary" disabled={busy} onClick={() => run(() => api.post(`/api/v1/account/invitations/${encodeURIComponent(inv.id)}/accept`, data.csrf))}>
              {t("account.org_accept")}
            </Btn>
          </div>
        </div>
      ))}
    </section>
  );
}

/** The user's organizations, and managing the ones they run. */
export function Organizations({ data, orgs, reload }: OrgsProps) {
  const { t } = useUI();
  const roleName = useRoleName();
  const { err, busy, run } = useOrgAction(reload);
  const [open, setOpen] = useState<string>();
  if (!data.organizations || !orgs) return null;
  return (
    <Group title={t("account.organizations")}>
      <Alert code={err} />
      <Invitations data={data} orgs={orgs} reload={reload} />
      {orgs.memberships.length === 0 ? (
        <Muted>{t("account.org_empty")}</Muted>
      ) : (
        <Rows>
          {orgs.memberships.map((m) => {
            const { id, name } = m.organization;
            return (
              <Row
                key={id}
                icon={<RowIcon icon={Building2} />}
                title={name}
                meta={[m.role, ...m.roles].map(roleName).join(", ")}
                actions={
                  <>
                    {m.manage && (
                      <RowBtn of={name} aria-expanded={open === id} onClick={() => setOpen(open === id ? undefined : id)}>
                        {t("account.org_manage")}
                      </RowBtn>
                    )}
                    <ConfirmButton
                      quiet
                      small
                      className={rowButton}
                      ariaLabel={`${t("account.org_leave")}: ${name}`}
                      label={t("account.org_leave")}
                      title={t("account.org_leave_title", { org: name })}
                      body={t("account.org_leave_body", { org: name })}
                      disabled={busy}
                      onConfirm={() => run(() => api.del(`/api/v1/account/organizations/${encodeURIComponent(id)}/members/${encodeURIComponent(data.user.id)}`, data.csrf))}
                    />
                  </>
                }
              >
                {m.manage && open === id && (
                  <div className="mt-4">
                    <ManageOrg m={m} csrf={data.csrf} self={data.user.id} />
                  </div>
                )}
              </Row>
            );
          })}
        </Rows>
      )}
    </Group>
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
