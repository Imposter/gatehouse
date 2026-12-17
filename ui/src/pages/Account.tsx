import { useEffect, useState } from "react";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, go, type Account as AccountData, type Redirect } from "../api";
import { ErrorPage } from "./ErrorPage";
import { Alert } from "../ui";
import { DeleteAccount, Linked, Passkeys, Password, Phone, Profile, Section, TwoStep } from "./Security";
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

export function Account() {
  const { t, setTheme, fmt } = useUI();
  const when = fmt.dateTime;
  const [data, setData] = useState<AccountData>();
  const [err, setErr] = useState<string>();
  const notice = new URLSearchParams(window.location.search).get("notice");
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

  return (
    <Card wide>
      <h1>{t("account.title")}</h1>
      {notice === "linked" && <Alert kind="info" code="account.notice_linked" />}
      {notice === "already_linked" && <Alert code="account.notice_already_linked" kind="info" />}
      <div className="gh-user">
        <span className="gh-avatar gh-avatar-initials" aria-hidden="true">
          {initials(data.user.name || data.user.email || "")}
        </span>
        <div className="gh-push">
          <div className="gh-strong">{data.user.name || data.user.email}</div>
          {data.user.name && data.user.email && <div className="gh-muted gh-small">{data.user.email}</div>}
        </div>
        <button
          className="gh-button gh-button-small gh-button-secondary"
          onClick={async () => {
            try {
              const r = await api.post<Redirect>("/api/v1/account/logout", data.csrf);
              go(r.redirect);
            } catch (e) {
              setErr(e instanceof ApiError ? e.code : "server_error");
            }
          }}
        >
          {t("account.sign_out")}
        </button>
      </div>
      {data.roles?.length > 0 && (
        <p className="gh-muted gh-small">
          {t("account.roles")}: {data.roles.join(", ")}
        </p>
      )}

      <SignInRequests csrf={data.csrf} />
      <Profile data={data} reload={load} />
      <AccountAttributes data={data} reload={load} />
      <Organizations data={data} />
      {!data.impersonation && (
        <>
          <h2 className="gh-section-title">{t("account.security")}</h2>
          <Password data={data} reload={load} />
          <TwoStep data={data} reload={load} />
          <Phone data={data} reload={load} />
          <Passkeys data={data} reload={load} />
          <Linked data={data} reload={load} />
        </>
      )}

      <Section title={t("account.apps")}>
      {data.apps.length === 0 ? (
        <p className="gh-muted">{t("account.apps_empty")}</p>
      ) : (
        <ul className="gh-list">
          {data.apps.map((a) => (
            <li key={a.grant_id}>
              <div>
                <div className="gh-strong">{a.client.name}</div>
                <div className="gh-muted gh-small">
                  {[a.resource?.name, t("account.app_last_used", { when: when(a.last_used_at) })].filter(Boolean).join(" · ")}
                </div>
              </div>
              <button
                className="gh-button gh-button-small gh-button-danger"
                onClick={() => act(() => api.del(`/api/v1/account/grants/${encodeURIComponent(a.grant_id)}`, data.csrf))}
              >
                {t("account.app_revoke")}
              </button>
            </li>
          ))}
        </ul>
      )}

      </Section>

      <Section title={t("account.sessions")}>
      <ul className="gh-list">
        {data.sessions.map((s) => (
          <li key={s.id}>
            <div>
              <div className="gh-strong">
                {browserName(t, s.user_agent)}
                {s.current && <span className="gh-badge">{t("account.session_current")}</span>}
              </div>
              <div className="gh-muted gh-small">
                {s.ip} · {when(s.last_seen_at)}
              </div>
            </div>
            {!s.current && (
              <button
                className="gh-button gh-button-small gh-button-secondary"
                onClick={() => act(() => api.del(`/api/v1/account/sessions/${encodeURIComponent(s.id)}`, data.csrf))}
              >
                {t("account.session_revoke")}
              </button>
            )}
          </li>
        ))}
      </ul>
      </Section>

      {!data.impersonation && <DeleteAccount data={data} />}
    </Card>
  );
}
