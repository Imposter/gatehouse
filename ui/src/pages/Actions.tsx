import { useEffect, useState } from "react";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, go, type Account, type Redirect } from "../api";
import { Alert, errorCode } from "../ui";
import { ErrorPage } from "./ErrorPage";
import { AccountAttributes } from "./AccountOrgs";
import { Passkeys, Password, Phone, Profile, TwoStep } from "./Security";

interface Actions {
  actions: string[];
  csrf: string;
  terms?: { version: string; url: string };
}

/** Required actions: what the account needs before the sign-in goes back to the app. */
export function ActionsPage() {
  const { t, setTheme } = useUI();
  const id = new URLSearchParams(window.location.search).get("i") ?? "";
  const [acts, setActs] = useState<Actions>();
  const [acc, setAcc] = useState<Account>();
  const [fatal, setFatal] = useState<string>();
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const base = `/api/v1/interactions/${encodeURIComponent(id)}/actions`;
  const load = async () => {
    try {
      const [a, d] = await Promise.all([api.get<Actions>(base), api.get<Account>("/api/v1/account")]);
      setTheme(d.theme);
      setActs(a);
      setAcc(d);
    } catch (e) {
      setTheme("default");
      setFatal(e instanceof ApiError ? e.code : "server_error");
    }
  };
  useEffect(() => {
    if (!id) setFatal("expired");
    else load();
  }, [id]);
  if (fatal) return <ErrorPage code={fatal} />;
  if (!acts || !acc) return <Loading />;
  const has = (a: string) => acts.actions.includes(a);
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setErr(undefined);
    try {
      await fn();
    } catch (e) {
      setErr(errorCode(e));
    } finally {
      setBusy(false);
    }
  };
  const next = () =>
    run(async () => {
      if (has("accept_terms") && acts.terms) {
        if (!accepted) throw new ApiError(400, "terms_required");
        await api.post(`${base}/terms`, acts.csrf, { version: acts.terms.version });
      }
      try {
        go((await api.post<Redirect>(`${base}/continue`, acts.csrf)).redirect);
      } catch (e) {
        await load();
        throw e;
      }
    });
  return (
    <Card wide>
      <h1>{t("actions.title")}</h1>
      <p className="gh-muted">{t("actions.body")}</p>
      {has("verify_email") && (
        <section className="gh-section">
          <h2>{t("account.email")}</h2>
          <div className="gh-section-body">
            <p>{t("actions.verify_email", { email: acc.profile.email ?? "" })}</p>
            <button
              className="gh-button gh-button-small gh-button-secondary"
              disabled={busy}
              onClick={() => run(() => api.post("/api/v1/account/email/resend", acc.csrf, {}))}
            >
              {t("account.verify_resend")}
            </button>
          </div>
        </section>
      )}
      {has("update_password") && (
        <>
          <p>{t("actions.update_password")}</p>
          <Password data={acc} reload={load} />
        </>
      )}
      {has("configure_totp") && (
        <>
          <p>{t("actions.configure_totp")}</p>
          <TwoStep data={acc} reload={load} />
        </>
      )}
      {has("configure_mfa") && (
        <>
          <p>{t("actions.configure_mfa")}</p>
          <TwoStep data={acc} reload={load} />
          <Passkeys data={acc} reload={load} />
          <Phone data={acc} reload={load} />
        </>
      )}
      {has("update_profile") && (
        <>
          <p>{t("actions.update_profile")}</p>
          <Profile data={acc} reload={load} />
          <AccountAttributes data={acc} reload={load} />
        </>
      )}
      {has("accept_terms") && acts.terms && (
        <section className="gh-section">
          <h2>{t("actions.terms")}</h2>
          <div className="gh-section-body">
            <p>
              <a href={acts.terms.url} target="_blank" rel="noopener noreferrer">
                {t("actions.terms_link", { version: acts.terms.version })}
              </a>
            </p>
            <label className="gh-check">
              <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} />
              {t("actions.terms_accept")}
            </label>
          </div>
        </section>
      )}
      <Alert code={err} />
      <div className="gh-actions">
        <button className="gh-button gh-button-primary" disabled={busy} onClick={next}>
          {t("continue")}
        </button>
      </div>
    </Card>
  );
}
