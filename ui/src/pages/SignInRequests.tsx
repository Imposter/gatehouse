import { useEffect, useState } from "react";
import { useUI } from "../App";
import { api, ApiError, go, type CIBARequest, type CIBARequests } from "../api";
import { Alert, errorCode } from "../ui";
import { Section } from "./Security";

function when(unix: number) {
  return new Date(unix * 1000).toLocaleTimeString(undefined, { timeStyle: "short" });
}

/**
 * Sign-in requests (OpenID Connect CIBA): apps that asked to sign the user in from
 * elsewhere, waiting for their approval. Shown only while there are some.
 */
export function SignInRequests({ csrf }: { csrf: string }) {
  const { t } = useUI();
  const [data, setData] = useState<CIBARequests>();
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const load = () =>
    api.get<CIBARequests>("/api/v1/account/ciba").then(setData, (e) => setErr(errorCode(e)));
  useEffect(() => {
    load();
  }, []);
  useEffect(() => {
    if (data?.requests.length && window.location.hash === "#sign-in-requests") {
      document.getElementById("sign-in-requests")?.scrollIntoView();
    }
  }, [data]);
  if (!data || data.requests.length === 0) return err ? <Alert code={err} /> : null;

  const decide = async (r: CIBARequest, decision: "allow" | "deny") => {
    setBusy(true);
    setErr(undefined);
    try {
      await api.post(`/api/v1/account/ciba/${encodeURIComponent(r.id)}`, csrf, { decision });
      await load();
    } catch (e) {
      if (e instanceof ApiError && (e.code === "reauth_required" || e.code === "mfa_required") && e.loginUrl) return go(e.loginUrl);
      setErr(errorCode(e));
      await load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div id="sign-in-requests">
      <Section title={t("account.ciba")}>
        <p className="gh-muted">{t("account.ciba_body")}</p>
        <Alert code={err} />
        <ul className="gh-list">
          {data.requests.map((r) => {
            const scopes = r.scopes.filter((s) => s !== "openid").map((s) => (t(`scope.${s}`) === `scope.${s}` ? s : t(`scope.${s}`)));
            return (
              <li key={r.id}>
                <div className="gh-push">
                  <div className="gh-strong">{t("account.ciba_from", { client: r.client.name })}</div>
                  {r.binding_message && (
                    <div>
                      {t("account.ciba_code")} <code className="gh-secret">{r.binding_message}</code>
                    </div>
                  )}
                  <div className="gh-muted gh-small">
                    {[r.resource?.name, scopes.join(", "), t("account.ciba_expires", { when: when(r.expires_at) })].filter(Boolean).join(" · ")}
                  </div>
                  {r.needs === "mfa" && <p className="gh-muted gh-small">{t("account.ciba_needs_mfa")}</p>}
                  {r.needs === "reauth" && <p className="gh-muted gh-small">{t("account.ciba_needs_reauth")}</p>}
                </div>
                <div className="gh-actions">
                  {r.needs ? (
                    <button className="gh-button gh-button-small" disabled={busy} onClick={() => go(data.reauth_url)}>
                      {t("account.reauth_button")}
                    </button>
                  ) : (
                    <button className="gh-button gh-button-small" disabled={busy} onClick={() => decide(r, "allow")}>
                      {t("account.ciba_allow")}
                    </button>
                  )}
                  <button className="gh-button gh-button-small gh-button-danger" disabled={busy} onClick={() => decide(r, "deny")}>
                    {t("account.ciba_deny")}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      </Section>
    </div>
  );
}
