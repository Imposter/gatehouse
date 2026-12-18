import { useState } from "react";
import { Card, useUI } from "../App";
import { api, ApiError, go, type Interaction, type Redirect } from "../api";
import { ErrorPage } from "./ErrorPage";
import { Btn, CardActions, Check, Muted, scopeAsk, ScopeList, Warning } from "../ui";

export function Consent({ ix, id }: { ix: Interaction; id: string }) {
  const { t } = useUI();
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const client = ix.client!;
  const user = ix.user!;
  const scopes = (ix.scopes ?? []).filter((s) => s !== "openid" || ix.scopes!.length === 1);
  const items = scopes.map((s) => scopeAsk(t, s));
  if (ix.resource) items.push({ text: t("consent.resource", { resource: ix.resource.name }) });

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
    <Card
      title={t("consent.title", { client: client.name })}
      description={
        <>
          {client.host && <p className="gh-host font-mono text-xs break-all">{client.host}</p>}
          <p className="mt-1">{t("consent.signed_in_as", { name: user.email || user.name || user.id })}</p>
        </>
      }
    >
      {ix.organization && <p className="gh-resource text-center text-sm font-medium">{t("consent.organization", { org: ix.organization.name })}</p>}
      <ScopeList heading={t("consent.scopes_heading")} items={items} />
      {ix.loopback ? (
        <Warning>{t("consent.loopback_warning")}</Warning>
      ) : (
        <>
          {client.kind !== "config" && !client.first_party && <Muted>{t("consent.unverified")}</Muted>}
          <Check id="gh-remember" checked={remember} onChange={setRemember}>
            {t("consent.remember")}
          </Check>
        </>
      )}
      <CardActions>
        <Btn disabled={busy} onClick={() => decide("deny")}>
          {t("consent.deny")}
        </Btn>
        <Btn tone="primary" disabled={busy} onClick={() => decide("allow")}>
          {t("consent.allow")}
        </Btn>
      </CardActions>
      {!ix.loopback && <Muted className="text-center text-[0.8125rem]">{t("consent.redirect", { host: ix.redirect_host ?? "" })}</Muted>}
    </Card>
  );
}
