import { useEffect, useState } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, go, type Account as AccountData, type Redirect } from "../api";
import { ErrorPage } from "./ErrorPage";
import { Alert, Btn, ConfirmButton, Item, List, Muted, Pill, Pills, Section, When, WhenIn } from "../ui";
import { DeleteAccount, Linked, Passkeys, Password, Phone, Profile, TwoStep } from "./Security";
import { SignInRequests } from "./SignInRequests";
import { AccountAttributes, Organizations } from "./AccountOrgs";
import type { Strings } from "../strings";

/** Up to two initials, for the avatar. */
function initials(name: string) {
  const parts = name.trim().split(/[\s@._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase() || "?";
}

function browserName(t: Strings, ua: string) {
  const m = /(Edg|Firefox|Chrome|Safari)\/[\d.]+/.exec(ua);
  const os = /(Windows|Mac OS X|Android|iPhone|iPad|Linux)/.exec(ua);
  const b = m ? (m[1] === "Edg" ? "Edge" : m[1]) : t("account.browser");
  return os ? t("account.browser_on", { browser: b, os: os[1].replace("Mac OS X", "macOS") }) : b;
}

const tabs = ["profile", "security", "apps"] as const;
type AccountTab = (typeof tabs)[number];
const tabLabel: Record<AccountTab, string> = { profile: "account.tab_profile", security: "account.security", apps: "account.tab_apps" };

/** The tab in the address (#security), or the one a notice is about. */
function initialTab(notice: string | null): AccountTab {
  const h = window.location.hash.slice(1);
  if ((tabs as readonly string[]).includes(h)) return h as AccountTab;
  return notice === "linked" || notice === "already_linked" ? "security" : "profile";
}

export function Account() {
  const { t, setTheme } = useUI();
  const [data, setData] = useState<AccountData>();
  const [err, setErr] = useState<string>();
  const notice = new URLSearchParams(window.location.search).get("notice");
  const [tab, setTabState] = useState<AccountTab>(() => initialTab(notice));
  const setTab = (x: AccountTab) => {
    setTabState(x);
    history.replaceState(null, "", x === "profile" ? window.location.pathname + window.location.search : `#${x}`);
  };
  const load = (): Promise<void> =>
    api.get<AccountData>("/api/v1/account").then(
      (d) => {
        setTheme(d.theme);
        setData(d);
      },
      (e) => {
        if (e instanceof ApiError && e.code === "login_required" && e.loginUrl) return go(e.loginUrl);
        setTheme("default");
        setErr(e instanceof ApiError ? e.code : "server_error");
      },
    );
  useEffect(() => {
    load();
  }, []);
  if (err) return <ErrorPage code={err} />;
  if (!data) return <Loading />;

  const act = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      await load();
    } catch (e) {
      setErr(e instanceof ApiError ? e.code : "server_error");
    }
  };

  const security = !data.impersonation;
  const signOut = async () => {
    try {
      const r = await api.post<Redirect>("/api/v1/account/logout", data.csrf);
      go(r.redirect);
    } catch (e) {
      setErr(e instanceof ApiError ? e.code : "server_error");
    }
  };

  return (
    <Card wide title={t("account.title")}>
      {notice === "linked" && <Alert kind="info" code="account.notice_linked" />}
      {notice === "already_linked" && <Alert code="account.notice_already_linked" kind="info" />}
      <div className="gh-user flex flex-wrap items-center gap-3">
        <span
          className="gh-avatar gh-avatar-initials inline-flex size-11 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[0.95rem] font-semibold text-primary"
          aria-hidden="true"
        >
          {initials(data.user.name || data.user.email || "")}
        </span>
        <div className="min-w-0 flex-1 basis-40">
          <div className="gh-strong truncate font-semibold">{data.user.name || data.user.email}</div>
          {data.user.name && data.user.email && <div className="truncate text-sm text-muted-foreground">{data.user.email}</div>}
        </div>
        <Btn small onClick={signOut}>
          {t("account.sign_out")}
        </Btn>
      </div>
      {data.roles?.length > 0 && (
        <div className="gh-roles -mt-2 flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
          <span>{t("account.roles")}</span>
          <Pills items={data.roles} max={6} />
        </div>
      )}

      <SignInRequests csrf={data.csrf} />

      <Tabs value={!security && tab === "security" ? "profile" : tab} onValueChange={(v) => setTab(v as AccountTab)} className="gh-tabs gap-4">
        <TabsList
          variant="line"
          className="h-auto w-full justify-start gap-x-4 overflow-x-auto overflow-y-hidden rounded-none border-b [scrollbar-width:none] sm:gap-x-5 border-border p-0 group-data-[orientation=horizontal]/tabs:h-auto"
        >
          {tabs.filter((x) => x !== "security" || security).map((x) => (
            <TabsTrigger
              key={x}
              value={x}
              className="h-10 flex-none rounded-none px-0.5 text-sm after:bg-primary group-data-[orientation=horizontal]/tabs:after:-bottom-px"
            >
              {t(tabLabel[x])}
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value="profile">
          <Profile data={data} reload={load} />
          <AccountAttributes data={data} reload={load} />
          <Organizations data={data} />
          {security && <DeleteAccount data={data} />}
        </TabsContent>
        {security && (
          <TabsContent value="security">
            <Password data={data} reload={load} />
            <TwoStep data={data} reload={load} />
            <Phone data={data} reload={load} />
            <Passkeys data={data} reload={load} />
            <Linked data={data} reload={load} />
          </TabsContent>
        )}
        <TabsContent value="apps">
          <Section title={t("account.apps")}>
            {data.apps.length === 0 ? (
              <Muted>{t("account.apps_empty")}</Muted>
            ) : (
              <List>
                {data.apps.map((a) => (
                  <Item
                    key={a.grant_id}
                    title={a.client.name}
                    meta={[a.resource?.name, <WhenIn text={t("account.app_last_used", { when: WhenIn.mark })} unix={a.last_used_at} />]}
                    actions={
                      <ConfirmButton
                        small
                        label={t("account.app_revoke")}
                        title={t("account.app_revoke_title", { app: a.client.name })}
                        body={t("account.app_revoke_body", { app: a.client.name })}
                        onConfirm={() => act(() => api.del(`/api/v1/account/grants/${encodeURIComponent(a.grant_id)}`, data.csrf))}
                      />
                    }
                  />
                ))}
              </List>
            )}
          </Section>
          <Section title={t("account.sessions")}>
            <List>
              {data.sessions.map((s) => (
                <Item
                  key={s.id}
                  title={browserName(t, s.user_agent)}
                  pills={s.current && <Pill tone="success">{t("account.session_current")}</Pill>}
                  meta={[<span className="tabular-nums">{s.ip}</span>, <When unix={s.last_seen_at} />]}
                  actions={
                    !s.current && (
                      <Btn small onClick={() => act(() => api.del(`/api/v1/account/sessions/${encodeURIComponent(s.id)}`, data.csrf))}>
                        {t("account.session_revoke")}
                      </Btn>
                    )
                  }
                />
              ))}
            </List>
          </Section>
        </TabsContent>
      </Tabs>
    </Card>
  );
}
