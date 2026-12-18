import { useState } from "react";
import { Card, useUI } from "../App";
import { api, go, type Interaction, type Redirect } from "../api";
import { Alert, Btn, errorCode, Stack } from "../ui";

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
    <Card
      title={t("organization.title")}
      description={
        <>
          {ix.client && <p>{t("login.subtitle", { client: ix.client.name })}</p>}
          {user && <p>{t("consent.signed_in_as", { name: user.email || user.name || user.id })}</p>}
        </>
      }
    >
      <Alert code={err} />
      <Stack>
        {(ix.organizations ?? []).map((o) => (
          <Btn key={o.id} block className="gh-button-provider" disabled={busy} onClick={() => choose(o.id)}>
            <span className="truncate">{o.name}</span>
          </Btn>
        ))}
      </Stack>
    </Card>
  );
}
