import { useState } from "react";
import { Card, useUI } from "../App";
import { api, ApiError, go, type Interaction, type Redirect } from "../api";
import { ErrorPage } from "./ErrorPage";

export function Consent({ ix, id }: { ix: Interaction; id: string }) {
  const { t } = useUI();
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const client = ix.client!;
  const user = ix.user!;
  const scopes = (ix.scopes ?? []).filter((s) => s !== "openid" || ix.scopes!.length === 1);

  async function decide(decision: "allow" | "deny") {
    setBusy(true);
    try {
      const r = await api.post<Redirect>(`/api/v1/interactions/${encodeURIComponent(id)}/consent`, ix.csrf!, {
        decision,
        remember: remember && decision === "allow",
      });
      go(r.redirect);
    } catch (e) {
      setErr(e instanceof ApiError ? e.code : "server_error");
      setBusy(false);
    }
  }
  if (err) return <ErrorPage code={err} />;

  return (
    <Card>
      <h1>{t("consent.title", { client: client.name })}</h1>
      {client.host && <p className="gh-host">{client.host}</p>}
      <p className="gh-muted">{t("consent.signed_in_as", { name: user.email || user.name || user.id })}</p>
      {ix.organization && <p className="gh-resource">{t("consent.organization", { org: ix.organization.name })}</p>}
      {ix.resource && <p className="gh-resource">{t("consent.resource", { resource: ix.resource.name })}</p>}
      {scopes.length > 0 && (
        <>
          <h2>{t("consent.scopes_heading")}</h2>
          <ul className="gh-scopes">
            {scopes.map((s) => (
              <li key={s}>{t(`scope.${s}`) === `scope.${s}` ? s : t(`scope.${s}`)}</li>
            ))}
          </ul>
        </>
      )}
      {ix.loopback ? (
        <p className="gh-warning" role="note">
          {t("consent.loopback_warning")}
        </p>
      ) : (
        <>
          {client.kind !== "config" && !client.first_party && (
            <p className="gh-muted gh-small">{t("consent.unverified")}</p>
          )}
          <p className="gh-muted gh-small">{t("consent.redirect", { host: ix.redirect_host ?? "" })}</p>
          <label className="gh-check">
            <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            {t("consent.remember")}
          </label>
        </>
      )}
      <div className="gh-actions">
        <button className="gh-button gh-button-secondary" disabled={busy} onClick={() => decide("deny")}>
          {t("consent.deny")}
        </button>
        <button className="gh-button gh-button-primary" disabled={busy} onClick={() => decide("allow")}>
          {t("consent.allow")}
        </button>
      </div>
    </Card>
  );
}
