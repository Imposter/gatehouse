import { useEffect, useState } from "react";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, go, type Account, type Redirect } from "../api";
import { Alert, Btn, Check, errorCode, Muted, Section, TextLink } from "../ui";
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
    <Card wide title={t("actions.title")} description={t("actions.body")}>
      <div className="flex flex-col">
      {has("verify_email") && (
        <Section title={t("account.email")}>
          <p className="text-sm">{t("actions.verify_email", { email: acc.profile.email ?? "" })}</p>
          <Btn disabled={busy} onClick={() => run(() => api.post("/api/v1/account/email/resend", acc.csrf, {}))}>
            {t("account.verify_resend")}
          </Btn>
        </Section>
      )}
      {has("update_password") && (
        <>
          <Muted className="pt-4">{t("actions.update_password")}</Muted>
          <Password data={acc} reload={load} />
        </>
      )}
      {has("configure_totp") && (
        <>
          <Muted className="pt-4">{t("actions.configure_totp")}</Muted>
          <TwoStep data={acc} reload={load} />
        </>
      )}
      {has("configure_mfa") && (
        <>
          <Muted className="pt-4">{t("actions.configure_mfa")}</Muted>
          <TwoStep data={acc} reload={load} />
          <Passkeys data={acc} reload={load} />
          <Phone data={acc} reload={load} />
        </>
      )}
      {has("update_profile") && (
        <>
          <Muted className="pt-4">{t("actions.update_profile")}</Muted>
          <Profile data={acc} reload={load} />
          <AccountAttributes data={acc} reload={load} />
        </>
      )}
      {has("accept_terms") && acts.terms && (
        <Section title={t("actions.terms")}>
          <p className="text-sm">
            <TextLink href={acts.terms.url} target="_blank" rel="noopener noreferrer">
              {t("actions.terms_link", { version: acts.terms.version })}
            </TextLink>
          </p>
          <Check id="gh-terms" checked={accepted} onChange={setAccepted}>
            {t("actions.terms_accept")}
          </Check>
        </Section>
      )}
      </div>
      <Alert code={err} />
      <div className="gh-actions flex justify-end border-t border-border pt-6">
        <Btn tone="primary" disabled={busy} onClick={next}>
          {t("continue")}
        </Btn>
      </div>
    </Card>
  );
}
