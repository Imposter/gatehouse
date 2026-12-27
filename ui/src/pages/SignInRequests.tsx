import { useEffect, useState } from "react";
import { useUI } from "../App";
import { api, ApiError, go, type CIBARequest, type CIBARequests } from "../api";
import { Alert, Btn, errorCode, Item, List, Muted, Pills, scopeLabel } from "../ui";

/**
 * Sign-in requests (OpenID Connect CIBA): apps that asked to sign the user in from
 * elsewhere, waiting for their approval. Shown only while there are some.
 */
export function SignInRequests({ csrf }: { csrf: string }) {
  const { t, fmt } = useUI();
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
    <section id="sign-in-requests" className="gh-section gh-waiting flex flex-col gap-4 rounded-xl border border-primary bg-card px-4 py-5 shadow-panel sm:px-5">
      <h2 className="text-lg leading-snug font-semibold tracking-[-0.01em]">{t("account.ciba")}</h2>
      <Muted>{t("account.ciba_body")}</Muted>
      <Alert code={err} />
      <List>
        {data.requests.map((r) => {
          const scopes = r.scopes.filter((s) => s !== "openid").map((s) => scopeLabel(t, s));
          return (
            <Item
              key={r.id}
              title={t("account.ciba_from", { client: r.client.name })}
              meta={[r.resource?.name, <span className="whitespace-nowrap">{t("account.ciba_expires", { when: fmt.time(r.expires_at) })}</span>]}
              actions={
                <>
                  {r.needs ? (
                    <Btn small tone="primary" disabled={busy} onClick={() => go(data.reauth_url)}>
                      {t("account.reauth_button")}
                    </Btn>
                  ) : (
                    <Btn small tone="primary" disabled={busy} onClick={() => decide(r, "allow")}>
                      {t("account.ciba_allow")}
                    </Btn>
                  )}
                  <Btn small disabled={busy} onClick={() => decide(r, "deny")}>
                    {t("account.ciba_deny")}
                  </Btn>
                </>
              }
            >
              {r.binding_message && (
                <div className="mt-1 text-sm">
                  {t("account.ciba_code")} <code className="gh-secret rounded-md bg-muted px-1.5 py-0.5 font-mono tracking-[0.04em]">{r.binding_message}</code>
                </div>
              )}
              {scopes.length > 0 && (
                <div className="mt-1.5">
                  <Pills items={scopes} max={4} />
                </div>
              )}
              {r.needs === "mfa" && <Muted className="mt-1">{t("account.ciba_needs_mfa")}</Muted>}
              {r.needs === "reauth" && <Muted className="mt-1">{t("account.ciba_needs_reauth")}</Muted>}
            </Item>
          );
        })}
      </List>
    </section>
  );
}
