import { useState } from "react";
import { Card, useUI } from "../App";
import { api, go, type Interaction, type Redirect } from "../api";
import { Alert, errorCode } from "../ui";

/** The organization picker: the user belongs to several, and the app needs one. */
export function OrganizationPicker({ ix, id }: { ix: Interaction; id: string }) {
  const { t } = useUI();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const user = ix.user;
  const choose = async (orgID: string) => {
    setBusy(true);
    setErr(undefined);
    try {
      const r = await api.post<Redirect>(`/api/v1/interactions/${encodeURIComponent(id)}/organization`, ix.csrf!, { organization: orgID });
      go(r.redirect);
    } catch (e) {
      setErr(errorCode(e));
      setBusy(false);
    }
  };
  return (
    <Card>
      <h1>{t("organization.title")}</h1>
      {ix.client && <p className="gh-muted">{t("login.subtitle", { client: ix.client.name })}</p>}
      {user && <p className="gh-muted gh-small">{t("consent.signed_in_as", { name: user.email || user.name || user.id })}</p>}
      <Alert code={err} />
      <div className="gh-stack">
        {(ix.organizations ?? []).map((o) => (
          <button key={o.id} className="gh-button gh-button-provider" disabled={busy} onClick={() => choose(o.id)}>
            {o.name}
          </button>
        ))}
      </div>
    </Card>
  );
}
