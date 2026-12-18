import { useEffect, useState, type FormEvent } from "react";
import { useUI } from "../App";
import { go } from "../api";
import { usePeopleApi, type UserFull } from "./api/people";
import { useConsole, useRoute, usePage } from "./context";
import { link } from "./route";
import {
  ActionError,
  Badge,
  Button,
  Checkbox,
  ConfirmDialog,
  Dialog,
  DialogFooter,
  Facts,
  Field,
  Fieldset,
  Menu,
  Muted,
  PageHeader,
  Panel,
  Pending,
  SecretDialog,
  Tabs,
  Toggle,
  TypedConfirmDialog,
  activeTab,
  BadgeList,
  StatusBadge,
  useAsyncAction,
  useFormat,
  useLoad,
  WhenCell,
  type MenuEntry,
  type TabItem,
} from "./components";
import { requiredActions, type RequiredAction } from "./pages/peopleLogic";
import { FormActions, Note, nowUnix, OrgRoles, SubHead, usePlural, useUpstreamName } from "./pages/peopleParts";
import { UserAccess, UserActivity, UserAttributes, UserGrants, UserSecurityTab, UserSessions } from "./UserTabs";
import { DirectoryBadge } from "./Users";

type UserDialog = "disable" | "mfa" | "signout" | "impersonate" | "delete" | "link";

/** One user: the header with their state and the actions menu, then a tab per part. */
export function UserDetail({ id }: { id: string }) {
  const { t } = useUI();
  const route = useRoute();
  const api = usePeopleApi();
  const { data, err, reload } = useLoad(() => api.user(id), [id]);
  const title = data ? data.user.name || data.user.email || data.user.id : id;
  usePage({ title, crumbs: [{ label: t("admin.nav.users"), href: link("users") }, { label: title }] });
  if (!data) return <Pending err={err} onRetry={reload} />;
  const tabs: TabItem[] = [
    { id: "overview", label: t("admin.people.tab.overview") },
    { id: "security", label: t("admin.people.tab.security") },
    { id: "sessions", label: t("admin.users.sessions"), count: data.sessions.length },
    { id: "grants", label: t("admin.nav.grants"), count: data.grants.length },
    { id: "access", label: t("admin.people.tab.access") },
    { id: "attributes", label: t("admin.users.attributes") },
    { id: "activity", label: t("admin.people.tab.activity") },
  ];
  const tab = activeTab(tabs, route.tab);
  return (
    <>
      <UserHeader data={data} reload={reload} />
      <Tabs label={t("admin.people.user_sections")} tabs={tabs} current={route.tab} base={["users", id]} />
      {tab === "overview" && <UserOverview data={data} reload={reload} />}
      {tab === "security" && <UserSecurityTab data={data} reload={reload} />}
      {tab === "sessions" && <UserSessions data={data} reload={reload} />}
      {tab === "grants" && <UserGrants data={data} reload={reload} />}
      {tab === "access" && <UserAccess data={data} />}
      {tab === "attributes" && <UserAttributes id={id} />}
      {tab === "activity" && <UserActivity id={id} />}
    </>
  );
}

/** The user's name and state, and the Actions menu with its dialogs. */
function UserHeader({ data, reload }: { data: UserFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const f = useFormat();
  const plural = usePlural();
  const { can, session, api: admin } = useConsole();
  const u = data.user;
  const name = u.name || u.email || u.id;
  const [dialog, setDialog] = useState<UserDialog>();
  const [resetLink, setResetLink] = useState("");
  const act = useAsyncAction();
  const close = () => setDialog(undefined);
  const locked = data.security.locked_until > nowUnix();
  const op = t("admin.people.note.operator");
  const opFresh = t("admin.people.note.operator_fresh");
  const adminFresh = t("admin.people.note.admin_fresh");
  const items: MenuEntry[] = [
    {
      label: t("admin.people.send_reset_link"),
      note: opFresh,
      hidden: !can("operator") || !!data.security.password_owner || u.disabled,
      onSelect: () =>
        act.run(() => api_reset(), {
          action: t("admin.people.action.reset_link", { name }),
          then: (r) => {
            setResetLink(r.link);
            setDialog("link");
          },
        }),
    },
    { label: t("admin.people.reset_factors"), note: opFresh, hidden: !can("operator"), onSelect: () => setDialog("mfa") },
    { label: t("admin.users.unlock"), note: op, hidden: !can("operator") || !locked, onSelect: () => act.run(() => adminUnlock(), { success: t("admin.users.unlocked"), then: reload }) },
    { label: t("admin.people.sign_out_everywhere"), note: op, hidden: !can("operator"), onSelect: () => setDialog("signout") },
    {
      label: t("admin.impersonate.start"),
      note: opFresh,
      hidden: !can("operator") || !session.impersonate || u.id === session.user.id || u.disabled,
      onSelect: () => setDialog("impersonate"),
    },
    u.disabled
      ? { label: t("admin.users.enable"), note: op, hidden: !can("operator"), onSelect: () => act.run(() => setDisabled(false), { success: t("admin.people.enabled_toast", { name }), then: reload }) }
      : { label: t("admin.users.disable"), note: op, hidden: !can("operator"), danger: true, onSelect: () => setDialog("disable") },
    ...(can("admin") ? (["separator", { label: t("admin.delete"), note: adminFresh, danger: true, onSelect: () => setDialog("delete") }] as MenuEntry[]) : []),
  ];
  // These calls already live in the shared admin API (adminApi.ts).
  const api_reset = () => admin.resetLink(u.id);
  const adminUnlock = () => admin.unlock(u.id);
  const setDisabled = (d: boolean) => admin.setDisabled(u.id, d);

  const badges = (
    <>
      {u.disabled && <StatusBadge status="disabled" />}
      {locked && (
        <Badge tone="warning" title={f.when(data.security.locked_until).full}>
          {t("admin.people.locked_until", { time: f.when(data.security.locked_until).short })}
        </Badge>
      )}
      {u.email && !u.email_verified && <StatusBadge status="unverified" />}
      {data.directory && <DirectoryBadge kind={data.directory.kind} id={data.directory.id} />}
      {!u.disabled && !locked && (u.email_verified || !u.email) && <StatusBadge status="active" />}
      {data.console && <Badge tone="primary">{t("admin.people.console_level", { level: t(`admin.level.${data.console}`) })}</Badge>}
    </>
  );
  const shown = items.filter((x) => x === "separator" || !x.hidden);
  return (
    <>
      <PageHeader
        avatar={name}
        title={name}
        subtitle={u.name && u.email ? u.email : undefined}
        badges={badges}
        actions={shown.some((x) => x !== "separator") && <Menu label={t("admin.actions")} items={items} />}
      />
      <ActionError err={act.err} />
      <ConfirmDialog
        open={dialog === "disable"}
        onClose={close}
        title={t("admin.people.disable_title", { name })}
        body={t("admin.people.disable_body", { email: u.email || u.id })}
        consequences={[
          plural("admin.people.disable_sessions", data.sessions.length),
          plural("admin.people.disable_grants", data.grants.length),
          t("admin.people.audited_as", { event: f.event("user_disabled") }),
        ]}
        confirmLabel={t("admin.users.disable")}
        success={t("admin.people.disabled_toast", { name })}
        onConfirm={async () => {
          await setDisabled(true);
          await reload();
        }}
      />
      <ConfirmDialog
        open={dialog === "mfa"}
        onClose={close}
        title={t("admin.people.reset_factors_title", { name })}
        body={t("admin.people.reset_factors_body")}
        consequences={[t("admin.people.reset_factors_list"), t("admin.people.audited_as", { event: f.event("mfa_reset") })]}
        confirmLabel={t("admin.people.reset_factors")}
        success={t("admin.users.mfa_reset")}
        onConfirm={async () => {
          await admin.resetMFA(u.id);
          await reload();
        }}
      />
      <SignOutDialog open={dialog === "signout"} onClose={close} data={data} reload={reload} />
      <ImpersonateDialog open={dialog === "impersonate"} onClose={close} data={data} />
      <TypedConfirmDialog
        open={dialog === "delete"}
        onClose={close}
        title={t("admin.people.delete_title", { name })}
        body={t("admin.people.delete_body")}
        consequences={[plural("admin.people.delete_sessions", data.sessions.length), plural("admin.people.delete_grants", data.grants.length)]}
        expected={u.email || u.id}
        confirmLabel={t("admin.users.delete")}
        success={t("admin.people.deleted_toast", { name })}
        onConfirm={async () => {
          await admin.deleteUser(u.id);
          window.location.hash = link("users");
        }}
      />
      <SecretDialog
        open={dialog === "link"}
        onClose={() => (close(), setResetLink(""))}
        title={t("admin.people.reset_link_title", { name })}
        body={t("admin.people.reset_link_body")}
        secret={resetLink}
      />
    </>
  );
}

/** "Sign out everywhere": every session ends; optionally every app's access too. */
export function SignOutDialog({ open, onClose, data, reload }: { open: boolean; onClose: () => void; data: UserFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const name = data.user.name || data.user.email || data.user.id;
  return (
    <Dialog open={open} onClose={onClose} title={t("admin.people.sign_out_title", { name })} tone="danger">
      {open && <SignOutBody onClose={onClose} data={data} reload={reload} name={name} />}
    </Dialog>
  );
}

function SignOutBody({ onClose, data, reload, name }: { onClose: () => void; data: UserFull; reload: () => Promise<unknown>; name: string }) {
  const { t } = useUI();
  const plural = usePlural();
  const api = usePeopleApi();
  const act = useAsyncAction();
  const [grants, setGrants] = useState(false);
  return (
    <>
      <p className="m-0">{plural("admin.people.sign_out_body", data.sessions.length)}</p>
      <Checkbox label={t("admin.people.sign_out_grants")} description={plural("admin.people.sign_out_grants_hint", data.grants.length)} checked={grants} onChange={setGrants} />
      <ActionError err={act.err} />
      <DialogFooter>
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button
          variant="danger"
          busy={act.busy}
          onClick={() =>
            act.run(() => api.revokeSessions(data.user.id, grants), {
              inline: true,
              success: (r) => t("admin.people.signed_out_toast", { name, sessions: String(r.sessions), grants: String(r.grants) }),
              toast: { href: link("users", data.user.id, "sessions"), linkLabel: t("admin.people.view_sessions") },
              then: async () => {
                onClose();
                await reload();
              },
            })
          }
        >
          {t("admin.people.sign_out_everywhere")}
        </Button>
      </DialogFooter>
    </>
  );
}

/** Signing in as the user, with a reason (audited; the user may be emailed). */
function ImpersonateDialog({ open, onClose, data }: { open: boolean; onClose: () => void; data: UserFull }) {
  const { t } = useUI();
  const name = data.user.name || data.user.email || data.user.id;
  return (
    <Dialog open={open} onClose={onClose} title={t("admin.people.impersonate_title", { name })} tone="accent">
      {open && <ImpersonateBody onClose={onClose} data={data} name={name} />}
    </Dialog>
  );
}

function ImpersonateBody({ onClose, data, name }: { onClose: () => void; data: UserFull; name: string }) {
  const { t } = useUI();
  const f = useFormat();
  const { api } = useConsole();
  const act = useAsyncAction();
  const [reason, setReason] = useState("");
  const len = reason.trim().length;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(async () => go((await api.impersonate(data.user.id, reason.trim())).redirect), { inline: true });
  };
  return (
    <form className="flex flex-col gap-3.5" onSubmit={submit}>
      <p className="m-0">{t("admin.impersonate.body")}</p>
      <Field label={t("admin.impersonate.reason")} rows={3} maxLength={500} value={reason} onChange={setReason} required autoFocus hint={t("admin.people.reason_hint", { n: f.number(len) })} />
      <Note>{t("admin.people.impersonate_note", { email: data.user.email || data.user.id })}</Note>
      <ActionError err={act.err} />
      <DialogFooter>
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy} disabled={len < 10 || len > 500}>
          {t("admin.people.impersonate_go", { name })}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** Overview: the summary, the profile (admins edit it), required actions, and where the user belongs. */
function UserOverview({ data, reload }: { data: UserFull; reload: () => Promise<unknown> }) {
  const { t, locale } = useUI();
  const plural = usePlural();
  const { can } = useConsole();
  const u = data.user;
  const upstreamName = useUpstreamName();
  const sec = data.security;
  const factors = [
    sec.passkeys ? plural("admin.people.passkeys_n", sec.passkeys) : "",
    sec.totp ? t("admin.people.authenticator") : "",
    sec.phone && sec.phone_verified ? t("admin.people.phone") : "",
  ].filter(Boolean);
  const identityName = data.identities.find((i) => i.upstream === u.upstream)?.provider;
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <Panel title={t("admin.people.summary")} id="sum">
        <Facts
          columns={3}
          items={[
            { label: t("admin.col.id"), value: u.id, mono: true },
            { label: t("admin.col.created"), value: <WhenCell unix={u.created_at} /> },
            {
              label: t("admin.col.email"),
              value: u.email ? u.email_verified ? t("admin.people.verified") : <Badge tone="warning">{t("admin.people.unverified")}</Badge> : undefined,
            },
            { label: t("admin.people.signs_in_with"), value: identityName ?? upstreamName(u.upstream) },
            { label: t("admin.col.last_login"), value: u.last_login_at ? <WhenCell unix={u.last_login_at} /> : <Muted>{t("admin.people.never")}</Muted> },
            {
              label: t("admin.people.phone"),
              value: sec.phone ? (
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <span className="tabular-nums">{sec.phone}</span>
                  {!sec.phone_verified && <Badge tone="warning">{t("admin.people.unverified")}</Badge>}
                </span>
              ) : undefined,
            },
            { label: t("admin.people.locale"), value: u.locale ? <span title={u.locale}>{localeName(u.locale, locale)}</span> : undefined },
            { label: t("admin.users.sessions"), value: plural("admin.people.sessions_active", data.sessions.length) },
            { label: t("admin.people.second_factor"), value: factors.length ? factors.join(", ") : <Muted>{t("admin.people.mfa.none")}</Muted> },
          ]}
        />
      </Panel>
      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
        {can("admin") && <ProfileForm data={data} reload={reload} />}
        <RequiredActions data={data} reload={reload} />
      </div>
      <Panel title={t("admin.people.orgs_and_groups")} id="acc" actions={<a href={link("users", u.id, "access")}>{t("admin.people.manage_access")}</a>}>
        <BelongsTo data={data} />
      </Panel>
    </div>
  );
}

/** A language tag's name in the page's language ("en-GB" -> "British English"), else the tag. */
function localeName(tag: string, locale: string): string {
  try {
    return new Intl.DisplayNames([locale], { type: "language" }).of(tag) ?? tag;
  } catch {
    return tag;
  }
}

function BelongsTo({ data }: { data: UserFull }) {
  const { t } = useUI();
  const { api } = useConsole();
  const access = useLoad(() => api.access(data.user.id), [data.user.id]);
  return (
    <div className="grid grid-cols-1 gap-x-6 gap-y-4 md:grid-cols-2">
      <div className="flex min-w-0 flex-col gap-2">
        <SubHead>{t("admin.nav.organizations")}</SubHead>
        {data.organizations.length === 0 ? (
          <Muted>{t("admin.people.no_orgs")}</Muted>
        ) : (
          <ul className="m-0 flex list-none flex-col gap-2 p-0">
            {data.organizations.map((o) => (
              <li key={o.id} className="flex flex-wrap items-center gap-2">
                <a href={link("organizations", o.slug || o.id)}>{o.name}</a>
                <OrgRoles roles={[o.role, ...o.roles]} />
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="flex min-w-0 flex-col gap-2">
        <SubHead>{t("admin.nav.groups")}</SubHead>
        {!access.data ? (
          <Pending err={access.err} />
        ) : access.data.groups.length === 0 ? (
          <Muted>{t("admin.people.no_groups")}</Muted>
        ) : (
          <ul className="m-0 flex list-none flex-wrap gap-x-4 gap-y-1.5 p-0">
            {access.data.groups.map((g) => (
              <li key={g}>
                <a href={link("groups", g)}>{g}</a>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

/** Name, email and whether it's confirmed (admins). */
function ProfileForm({ data, reload }: { data: UserFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const api = usePeopleApi();
  const u = data.user;
  const [name, setName] = useState(u.name ?? "");
  const [email, setEmail] = useState(u.email ?? "");
  const [verified, setVerified] = useState(u.email_verified);
  useEffect(() => {
    setName(u.name ?? "");
    setEmail(u.email ?? "");
    setVerified(u.email_verified);
  }, [u.name, u.email, u.email_verified]);
  const act = useAsyncAction();
  const emailChanged = email.trim().toLowerCase() !== (u.email ?? "").toLowerCase();
  const changed = name.trim() !== (u.name ?? "") || emailChanged || verified !== u.email_verified;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const patch: { name?: string; email?: string; email_verified?: boolean } = {};
    if (name.trim() !== (u.name ?? "")) patch.name = name.trim();
    if (emailChanged) patch.email = email.trim();
    if (verified !== u.email_verified || emailChanged) patch.email_verified = verified;
    act.run(() => api.updateUser(u.id, patch), { success: t("admin.people.profile_saved"), then: reload });
  };
  return (
    <Panel title={t("admin.people.profile")} id="prof" note={t("admin.people.admins_edit")}>
      <form className="flex flex-col gap-3.5" onSubmit={submit}>
        <Field label={t("admin.col.name")} value={name} onChange={setName} maxLength={128} autoComplete="off" />
        <Field
          label={t("admin.col.email")}
          type="email"
          value={email}
          onChange={(v) => (setEmail(v), v.trim().toLowerCase() !== (u.email ?? "").toLowerCase() && setVerified(false))}
          autoComplete="off"
        />
        <Toggle label={t("admin.people.email_verified")} description={t("admin.people.email_verified_hint")} checked={verified} onChange={setVerified} />
        <ActionError err={act.err} />
        <FormActions>
          <Button type="submit" variant="primary" busy={act.busy} disabled={!changed}>
            {t("admin.save")}
          </Button>
        </FormActions>
      </form>
    </Panel>
  );
}

/** What the user must do at their next sign-in (operators set it). */
function RequiredActions({ data, reload }: { data: UserFull; reload: () => Promise<unknown> }) {
  const { t } = useUI();
  const { can } = useConsole();
  const api = usePeopleApi();
  const current = (data.user.required_actions ?? []) as RequiredAction[];
  const [chosen, setChosen] = useState<Set<RequiredAction>>(new Set(current));
  useEffect(() => setChosen(new Set(current)), [current.join(" ")]);
  const act = useAsyncAction();
  const name = data.user.name || data.user.email || data.user.id;
  if (!can("operator")) {
    return (
      <Panel title={t("admin.people.required_actions")} id="ra">
        {current.length ? <BadgeList values={current} label={(a) => t(`admin.people.ra.${a}`)} max={requiredActions.length} /> : <Muted>{t("admin.people.no_required_actions")}</Muted>}
      </Panel>
    );
  }
  const changed = chosen.size !== current.length || current.some((a) => !chosen.has(a));
  const toggle = (a: RequiredAction, on: boolean) => {
    const s = new Set(chosen);
    if (on) s.add(a);
    else s.delete(a);
    setChosen(s);
  };
  return (
    <Panel title={t("admin.people.required_actions")} id="ra" note={t("admin.people.operators_set")}>
      <form
        className="flex flex-col gap-3.5"
        onSubmit={(e) => {
          e.preventDefault();
          act.run(
            () =>
              api.setRequiredActions(
                data.user.id,
                requiredActions.filter((a) => chosen.has(a)),
              ),
            { success: t("admin.people.required_saved"), then: reload },
          );
        }}
      >
        <Fieldset legend={t("admin.people.required_legend", { name })}>
          {requiredActions.map((a) => (
            <Checkbox key={a} label={t(`admin.people.ra.${a}`)} checked={chosen.has(a)} onChange={(on) => toggle(a, on)} />
          ))}
        </Fieldset>
        <ActionError err={act.err} />
        <FormActions>
          <Button type="submit" variant="primary" busy={act.busy} disabled={!changed}>
            {t("admin.save")}
          </Button>
        </FormActions>
      </form>
    </Panel>
  );
}
