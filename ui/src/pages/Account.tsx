import { useEffect, useRef, useState, type ReactNode } from "react";
import { ChevronRight, CircleUser, House, Laptop, Shield, ShieldAlert, ShieldCheck, Smartphone, type LucideIcon } from "lucide-react";
import { Brand, CardCtx, useUI } from "../App";
import { api, ApiError, go, type Account as AccountData, type AccountOrgs, type Redirect } from "../api";
import { ErrorPage } from "./ErrorPage";
import { languageName } from "../i18n";
import { Alert, Btn, ConfirmButton, errorCode, Form, Muted, Pill, Pills, scopeLabel, SelectField, When, WhenIn } from "../ui";
import { AttributesGroup, Invitations, Organizations } from "./AccountOrgs";
import { DialogCancel, dots, FormDialog, Group, Row, RowBtn, rowButton, RowIcon, Rows } from "./AccountParts";
import { CodesDialog, PhoneRow, SecurityView } from "./AccountSecurity";
import { DeleteAccount, EmailForm, hasSecondStep, NameForm, signsInHere, useAction, type Reload } from "./Security";
import { SignInRequests } from "./SignInRequests";
import type { Strings } from "../strings";
import { cn } from "@/lib/utils";

/**
 * The account page: an overview (how well the account is protected, what waits for an
 * answer), then the personal info, sign-in and security, and apps and devices. The address
 * says which one (#security), so links and the back button work.
 */

/** Up to two initials, for the avatar. */
function initials(name: string) {
  const parts = name.trim().split(/[\s@._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase() || "?";
}

function browserName(t: Strings, ua: string) {
  const m = /(Edg|Firefox|Chrome|Safari)\/[\d.]+/.exec(ua);
  const os = /(Windows|iPhone|iPad|Mac OS X|Android|Linux)/.exec(ua);
  const b = m ? (m[1] === "Edg" ? "Edge" : m[1]) : t("account.browser");
  return os ? t("account.browser_on", { browser: b, os: os[1].replace("Mac OS X", "macOS") }) : b;
}

const views = ["overview", "profile", "security", "apps"] as const;
type View = (typeof views)[number];
const viewInfo: Record<View, { label: string; short: string; icon: LucideIcon }> = {
  overview: { label: "account.overview", short: "account.overview", icon: House },
  profile: { label: "account.tab_profile", short: "account.nav_profile", icon: CircleUser },
  security: { label: "account.security", short: "account.nav_security", icon: Shield },
  apps: { label: "account.tab_apps", short: "account.nav_apps", icon: Laptop },
};

/** The view in the address, or the one a notice is about. */
function currentView(notice: string | null): View {
  const h = window.location.hash.slice(1);
  if ((views as readonly string[]).includes(h)) return h as View;
  return h === "" && (notice === "linked" || notice === "already_linked") ? "security" : "overview";
}

export function Account() {
  const { t, setTheme } = useUI();
  const [data, setData] = useState<AccountData>();
  const [orgs, setOrgs] = useState<AccountOrgs>();
  const [fatal, setFatal] = useState<string>();
  const notice = new URLSearchParams(window.location.search).get("notice");
  const [view, setView] = useState<View>(() => currentView(notice));
  const heading = useRef<HTMLHeadingElement>(null);
  const load = async () => {
    try {
      const d = await api.get<AccountData>("/api/v1/account");
      setTheme(d.theme);
      // With the rest, so an invitation doesn't push the page down when it arrives.
      if (d.organizations) await loadOrgs();
      setData(d);
    } catch (e) {
      if (e instanceof ApiError && e.code === "login_required" && e.loginUrl) return go(e.loginUrl);
      setFatal(errorCode(e));
    }
  };
  const loadOrgs = () => api.get<AccountOrgs>("/api/v1/account/organizations").then(setOrgs, () => {});
  useEffect(() => {
    load();
    const on = () => {
      setView(currentView(notice));
      window.scrollTo(0, 0);
      // A screen reader hears the new view's name.
      requestAnimationFrame(() => heading.current?.focus({ preventScroll: true }));
    };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  if (fatal) return <ErrorPage code={fatal} />;
  if (!data) return <AccountLoading />;

  const shown = views.filter((v) => v !== "security" || !data.impersonation);
  const at = shown.includes(view) ? view : "overview";
  const signOut = async () => {
    try {
      go((await api.post<Redirect>("/api/v1/account/logout", data.csrf)).redirect);
    } catch (e) {
      setFatal(errorCode(e));
    }
  };
  const nav = (className: string, item: (v: View) => ReactNode) => (
    <nav aria-label={t("account.title")} className={cn("gh-account-nav", className)}>
      {shown.map(item)}
    </nav>
  );
  const link = (v: View, className: string, icon: string, text: string) => {
    const Icon = viewInfo[v].icon;
    return (
      <a
        key={v}
        href={`#${v}`}
        aria-current={v === at ? "page" : undefined}
        className={cn("rounded-lg font-medium outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50", className)}
      >
        <Icon className={icon} strokeWidth={1.75} aria-hidden="true" />
        <span>{t(text)}</span>
      </a>
    );
  };
  return (
    <CardCtx.Provider value={{ wide: true }}>
      <div className="gh-page gh-account min-h-svh bg-surface-sunken pb-24 text-[0.9375rem] leading-normal md:pb-12">
        <header className="gh-account-bar border-b border-border bg-card">
          <div className="mx-auto flex h-16 max-w-[67.5rem] items-center gap-3 px-4 sm:px-8">
            <Brand small />
            <span className="min-w-0 flex-1 truncate font-semibold">{t("account.title")}</span>
            <Btn small className={cn(rowButton, "-me-3.5 border-transparent bg-transparent shadow-none dark:border-transparent dark:bg-transparent")} onClick={signOut}>
              {t("account.sign_out")}
            </Btn>
          </div>
        </header>
        <div className="mx-auto flex max-w-[67.5rem] items-start gap-14 px-4 pt-6 sm:px-8 md:pt-10">
          {nav("sticky top-10 hidden w-54 shrink-0 flex-col gap-1 md:flex", (v) =>
            link(
              v,
              "flex min-h-11 items-center gap-3 px-3 text-soft-foreground hover:bg-accent aria-[current=page]:bg-primary/10 aria-[current=page]:text-primary",
              "size-5 shrink-0",
              viewInfo[v].label,
            ),
          )}
          <main className="flex max-w-[45rem] min-w-0 flex-1 flex-col gap-8">
            {at === "overview" ? (
              <Who data={data} headingRef={heading} />
            ) : (
              <h1 ref={heading} tabIndex={-1} className="font-heading text-2xl leading-tight font-semibold tracking-[-0.02em] outline-none">
                {t(viewInfo[at].label)}
              </h1>
            )}
            {notice === "linked" && at === "security" && <Alert kind="info" code="account.notice_linked" />}
            {notice === "already_linked" && at === "security" && <Alert code="account.notice_already_linked" kind="info" />}
            {at === "overview" && <Overview data={data} orgs={orgs} reloadOrgs={loadOrgs} />}
            {at === "profile" && <PersonalView data={data} reload={load} orgs={orgs} reloadOrgs={loadOrgs} />}
            {at === "security" && <SecurityView data={data} reload={load} />}
            {at === "apps" && <AppsView data={data} reload={load} />}
          </main>
        </div>
        {nav(
          "fixed inset-x-0 bottom-0 z-10 flex border-t border-border bg-card px-1.5 pt-1.5 pb-[max(0.375rem,env(safe-area-inset-bottom))] md:hidden",
          (v) =>
            link(
              v,
              "flex min-h-13 min-w-0 flex-1 flex-col items-center justify-center gap-0.5 text-center text-xs leading-tight text-muted-foreground aria-[current=page]:text-primary",
              "size-5.5 shrink-0",
              viewInfo[v].short,
            ),
        )}
      </div>
    </CardCtx.Provider>
  );
}

/** The page before its data: its bar and background, which stay where they are when it comes. */
function AccountLoading() {
  const { t } = useUI();
  return (
    <main className="gh-page gh-account min-h-svh bg-surface-sunken" aria-busy="true">
      <div className="gh-account-bar h-16.25 border-b border-border bg-card" />
      <span className="sr-only" role="status">
        {t("loading")}
      </span>
    </main>
  );
}

// ---- overview -----------------------------------------------------------------------------

function Who({ data, headingRef }: { data: AccountData; headingRef: React.Ref<HTMLHeadingElement> }) {
  const { name, email } = data.user;
  return (
    <div className="gh-user flex items-center gap-4">
      <span
        className="gh-avatar gh-avatar-initials inline-flex size-16 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[1.375rem] font-semibold text-primary"
        aria-hidden="true"
      >
        {initials(name || email || "")}
      </span>
      <div className="min-w-0">
        <h1 ref={headingRef} tabIndex={-1} className="font-heading text-2xl leading-tight font-semibold tracking-[-0.02em] break-words outline-none">
          {name || email}
        </h1>
        {name && email && <div className="mt-0.5 truncate text-muted-foreground">{email}</div>}
      </div>
    </div>
  );
}

/** What to say of the account's protection: the first thing worth doing, or that all is well. */
function protection(data: AccountData): { id: "good" | "second" | "codes" | "email" | "provider"; view: View } {
  const sec = data.security;
  if (sec.features.email && data.profile.email && !data.profile.email_verified) return { id: "email", view: "profile" };
  if (signsInHere(data) && !hasSecondStep(data)) return { id: "second", view: "security" };
  if (hasSecondStep(data) && sec.recovery_codes_left === 0) return { id: "codes", view: "security" };
  // Only another provider's sign-in, or a directory's: its protection isn't ours to judge.
  if (!hasSecondStep(data) && sec.identities.length > 0) return { id: "provider", view: "security" };
  return { id: "good", view: "security" };
}

function Overview({ data, orgs, reloadOrgs }: { data: AccountData; orgs?: AccountOrgs; reloadOrgs: Reload }) {
  const { t } = useUI();
  const sec = data.security;
  const p = protection(data);
  const good = p.id === "good" || p.id === "provider";
  const second = [sec.totp && t("account.totp"), sec.phone_verified && sec.features.sms && t("account.phone_codes"), !sec.totp && sec.passkeys.length > 0 && t("account.passkey")].filter(Boolean);
  const facts: { label: string; value: string; view: View }[] = [
    ...(sec.features.passkeys
      ? [{ label: t("account.passkeys"), value: sec.passkeys.length > 2 ? String(sec.passkeys.length) : sec.passkeys.map((x) => x.name).join(", ") || t("account.none"), view: "security" as View }]
      : []),
    ...(signsInHere(data) ? [{ label: t("account.second"), value: second.join(", ") || t("account.totp_off"), view: "security" as View }] : []),
    ...(hasSecondStep(data) ? [{ label: t("account.recovery"), value: t("account.recovery_left", { n: String(sec.recovery_codes_left) }), view: "security" as View }] : []),
    { label: t("account.signed_in_on"), value: t("account.devices", { n: String(data.sessions.length) }), view: "apps" },
  ];
  const recent = [...data.apps].sort((a, b) => b.last_used_at - a.last_used_at).slice(0, 3);
  const Icon = good ? ShieldCheck : ShieldAlert;
  return (
    <>
      <SignInRequests csrf={data.csrf} />
      <Invitations data={data} orgs={orgs} reload={reloadOrgs} />
      {!data.impersonation && (
        <section className="gh-section gh-protection overflow-hidden rounded-xl border border-border bg-card shadow-panel">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-5 sm:px-5">
            <span
              className={cn(
                "inline-flex size-11 shrink-0 items-center justify-center rounded-xl",
                good ? "bg-success text-success-foreground" : "bg-warning text-warning-foreground",
              )}
              aria-hidden="true"
            >
              <Icon className="size-6" strokeWidth={1.75} />
            </span>
            <div className="min-w-0 flex-1 basis-52">
              <h2 className="text-lg leading-snug font-semibold tracking-[-0.01em]">{t(`account.status_${p.id}`, { provider: sec.identities.map((x) => x.provider).join(", ") })}</h2>
              <Muted>{t(`account.status_${p.id}_body`)}</Muted>
            </div>
            {!good && (
              <Btn asChild tone="primary">
                <a href={`#${p.view}`}>{t("account.status_fix")}</a>
              </Btn>
            )}
          </div>
          <ul>
            {facts.map((f) => (
              <li key={f.label} className="border-t border-border">
                <a
                  href={`#${f.view}`}
                  className="flex min-h-14 items-center gap-3 px-4 py-2 outline-none hover:bg-muted focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:ring-inset sm:px-5"
                >
                  <span className="shrink-0 font-medium">{f.label}</span>
                  <span className="min-w-0 flex-1 truncate text-end text-sm text-muted-foreground">{f.value}</span>
                  <ChevronRight className="size-4.5 shrink-0 text-muted-foreground rtl:rotate-180" aria-hidden="true" />
                </a>
              </li>
            ))}
          </ul>
        </section>
      )}
      {recent.length > 0 && (
        <Group
          title={t("account.recent_apps")}
          aside={
            <a href="#apps" className="gh-link rounded-sm py-1 font-medium text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50">
              {t("account.see_all")}
            </a>
          }
        >
          <ul className="grid gap-3 sm:grid-cols-3">
            {recent.map((a) => (
              <li key={a.grant_id} className="flex min-w-0 items-center gap-3 rounded-xl border border-border bg-card p-4 shadow-panel">
                <RowIcon text={initials(a.client.name).slice(0, 1)} />
                <div className="min-w-0">
                  <div className="gh-strong truncate font-semibold">{a.client.name}</div>
                  <div className="truncate text-[0.8125rem] text-muted-foreground">
                    <When ago unix={a.last_used_at} />
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </Group>
      )}
    </>
  );
}

// ---- personal info --------------------------------------------------------------------------

function PersonalView({ data, reload, orgs, reloadOrgs }: { data: AccountData; reload: Reload; orgs?: AccountOrgs; reloadOrgs: Reload }) {
  const { t } = useUI();
  const [open, setOpen] = useState<"name" | "email" | "language">();
  const [note, setNote] = useState<string>();
  const [codes, setCodes] = useState<string[]>();
  const [locale, setLocale] = useState(data.profile.locale);
  const a = useAction(reload);
  const p = data.profile;
  const sec = data.security;
  const edit = (x: typeof open) => {
    setNote(undefined);
    setOpen(x);
  };
  const close = () => setOpen(undefined);
  return (
    <>
      <Alert code={a.err} />
      <Alert code={note} kind="info" />
      <Rows>
        <Row
          label={t("account.name")}
          title={p.name || t("account.not_set")}
          actions={
            <RowBtn of={t("account.name")} onClick={() => edit("name")}>
              {t("account.edit")}
            </RowBtn>
          }
        />
        <Row
          label={t("account.email")}
          title={p.email || t("account.not_set")}
          pills={p.email && !p.email_verified && <Pill tone="warning">{t("account.email_unverified")}</Pill>}
          actions={
            sec.features.email && (
              <>
                {p.email && !p.email_verified && (
                  <RowBtn
                    add
                    of={t("account.email")}
                    disabled={a.busy}
                    onClick={() =>
                      a.run(async () => {
                        setNote(undefined);
                        await api.post("/api/v1/account/email/resend", data.csrf, {});
                        setNote("account.verify_sent");
                      })
                    }
                  >
                    {t("account.verify_resend")}
                  </RowBtn>
                )}
                <RowBtn of={t("account.email")} onClick={() => edit("email")}>
                  {t("account.change")}
                </RowBtn>
              </>
            )
          }
        />
        {!data.impersonation && sec.features.phone && !sec.features.sms && <PhoneRow data={data} reload={reload} onCodes={setCodes} />}
        {p.locales.length > 1 && (
          <Row
            label={t("account.language")}
            title={p.locale ? <span lang={p.locale}>{languageName(p.locale)}</span> : t("account.language_auto")}
            actions={
              <RowBtn of={t("account.language")} onClick={() => edit("language")}>
                {t("account.change")}
              </RowBtn>
            }
          />
        )}
        {data.roles?.length > 0 && (
          <li className="gh-roles px-4 py-3 sm:px-5">
            <div className="text-[0.8125rem] text-muted-foreground">{t("account.roles")}</div>
            <div className="mt-1">
              <Pills items={data.roles} max={6} />
            </div>
          </li>
        )}
      </Rows>
      <AttributesGroup data={data} reload={reload} />
      <Organizations data={data} orgs={orgs} reload={reloadOrgs} />
      {!data.impersonation && <DeleteAccount data={data} />}

      {open === "name" && (
        <FormDialog title={t("account.name")} onClose={close}>
          <NameForm data={data} reload={reload} onDone={close} secondary={<DialogCancel />} />
        </FormDialog>
      )}
      {open === "email" && (
        <FormDialog title={t("account.change_email")} onClose={close}>
          <EmailForm
            data={data}
            reload={reload}
            onDone={(email) => {
              close();
              setNote(email ? t("account.email_pending", { email }) : "account.saved");
            }}
            secondary={<DialogCancel />}
          />
        </FormDialog>
      )}
      {open === "language" && (
        <FormDialog title={t("account.language")} onClose={close}>
          <Form
            submit={t("account.save")}
            secondary={<DialogCancel />}
            onSubmit={async () => {
              await api.patch("/api/v1/account/profile", data.csrf, { locale });
              window.location.reload(); // the page, in the language just chosen
            }}
          >
            <SelectField
              id="f-account-language"
              ariaLabel={t("account.language")}
              value={locale}
              onChange={setLocale}
              options={[{ value: "", label: t("account.language_auto") }, ...p.locales.map((l) => ({ value: l, label: languageName(l), lang: l }))]}
            />
          </Form>
        </FormDialog>
      )}
      {codes && <CodesDialog codes={codes} onDone={() => setCodes(undefined)} />}
    </>
  );
}

// ---- apps and devices -------------------------------------------------------------------------

function AppsView({ data, reload }: { data: AccountData; reload: Reload }) {
  const { t } = useUI();
  const a = useAction(reload);
  const others = data.sessions.some((s) => !s.current);
  const sessions = [...data.sessions].sort((x, y) => Number(y.current) - Number(x.current) || y.last_seen_at - x.last_seen_at);
  return (
    <>
      <Alert code={a.err} />
      <Group
        title={t("account.sessions")}
        aside={
          others && (
            <ConfirmButton
              quiet
              small
              className={cn(rowButton, "text-primary")}
              label={t("account.sign_out_others")}
              title={t("account.sign_out_others_title")}
              body={t("account.sign_out_others_body")}
              disabled={a.busy}
              onConfirm={() => a.run(() => api.del("/api/v1/account/sessions", data.csrf))}
            />
          )
        }
      >
        <Rows>
          {sessions.map((s) => {
            const name = browserName(t, s.user_agent);
            return (
              <Row
                key={s.id}
                icon={<RowIcon icon={/iPhone|Android|Mobile/.test(s.user_agent) ? Smartphone : Laptop} />}
                title={name}
                meta={dots(s.current ? t("account.active_now") : <When ago unix={s.last_seen_at} />, <span className="tabular-nums">{s.ip}</span>)}
                actions={
                  s.current ? (
                    <Pill tone="success">{t("account.session_current")}</Pill>
                  ) : (
                    <RowBtn of={name} disabled={a.busy} onClick={() => a.run(() => api.del(`/api/v1/account/sessions/${encodeURIComponent(s.id)}`, data.csrf))}>
                      {t("account.session_revoke")}
                    </RowBtn>
                  )
                }
              />
            );
          })}
        </Rows>
      </Group>
      <Group title={t("account.apps")} help={data.apps.length > 0 ? t("account.apps_body") : undefined}>
        {data.apps.length === 0 ? (
          <Muted>{t("account.apps_empty")}</Muted>
        ) : (
          <Rows>
            {data.apps.map((x) => (
              <Row
                key={x.grant_id}
                icon={<RowIcon text={initials(x.client.name).slice(0, 1)} />}
                title={x.client.name}
                meta={
                  <>
                    <div>{dots(...x.scopes.filter((s) => s !== "openid" || x.scopes.length === 1).map((s) => scopeLabel(t, s)))}</div>
                    <div>{dots(x.resource?.name, <WhenIn ago text={t("account.app_last_used", { when: WhenIn.mark })} unix={x.last_used_at} />)}</div>
                  </>
                }
                actions={
                  <ConfirmButton
                    quiet
                    small
                    className={rowButton}
                    ariaLabel={`${t("account.app_revoke")}: ${x.client.name}`}
                    label={t("account.app_revoke")}
                    title={t("account.app_revoke_title", { app: x.client.name })}
                    body={t("account.app_revoke_body", { app: x.client.name })}
                    onConfirm={() => a.run(() => api.del(`/api/v1/account/grants/${encodeURIComponent(x.grant_id)}`, data.csrf))}
                  />
                }
              />
            ))}
          </Rows>
        )}
      </Group>
    </>
  );
}
