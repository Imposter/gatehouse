import { useState } from "react";
import { Card, useUI } from "../App";
import { api, ApiError, basePath, go, type Interaction, type Redirect } from "../api";
import { ErrorPage } from "./ErrorPage";

export function Logout({ ix, id }: { ix: Interaction; id: string }) {
  const { t } = useUI();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  async function confirm() {
    setBusy(true);
    try {
      const r = await api.post<Redirect>(`/api/v1/interactions/${encodeURIComponent(id)}/logout`, ix.csrf!);
      go(r.redirect);
    } catch (e) {
      setErr(e instanceof ApiError ? e.code : "server_error");
      setBusy(false);
    }
  }
  if (err) return <ErrorPage code={err} />;
  return (
    <Card>
      <h1>{t("logout.title")}</h1>
      <p className="gh-muted">
        {ix.client ? t("logout.body", { client: ix.client.name }) : t("logout.body_plain")}
      </p>
      <div className="gh-actions">
        <a className="gh-button gh-button-secondary" href={`${basePath}/account`}>
          {t("logout.cancel")}
        </a>
        <button className="gh-button gh-button-primary" disabled={busy} onClick={confirm}>
          {t("logout.confirm")}
        </button>
      </div>
    </Card>
  );
}
