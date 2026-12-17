import { useEffect, useState } from "react";
import { Card, useUI } from "../App";
import { api, ApiError, go, type Client, type Interaction, type Redirect } from "../api";
import { ErrorPage } from "./ErrorPage";
import { Alert, errorCode, Field, Form } from "../ui";

interface DeviceCodeResult extends Redirect {
  client: Client;
}

/**
 * The device verification page: the user types the code their device shows. A code that
 * came in the link is looked up at once, so the page can name the client, but nothing
 * happens until the user clicks Continue: for a first-party client that click (and signing
 * in) is the approval.
 */
export function DeviceEntry() {
  const { t, setTheme } = useUI();
  const q = new URLSearchParams(window.location.search);
  const prefilled = q.get("code") ?? "";
  const [code, setCode] = useState(prefilled);
  const [found, setFound] = useState<{ code: string; result: DeviceCodeResult }>();
  const [lookupErr, setLookupErr] = useState<string>();
  const done = q.get("done");
  useEffect(() => setTheme("default"), []);
  useEffect(() => {
    if (!prefilled || done) return;
    let live = true;
    api
      .public<DeviceCodeResult>("/api/v1/device", { user_code: prefilled })
      .then((result) => live && setFound({ code: prefilled, result }))
      .catch((e) => live && setLookupErr(errorCode(e)));
    return () => {
      live = false;
    };
  }, []);
  if (done === "approved" || done === "denied")
    return (
      <Card>
        <h1>{t(`device.${done}_title`)}</h1>
        <p className="gh-muted" role="status">
          {t(`device.${done}_body`)}
        </p>
      </Card>
    );
  const shown = found && found.code === code ? found.result : undefined;
  return (
    <Card>
      <h1>{t("device.title")}</h1>
      <p className="gh-muted">{t("device.body")}</p>
      {lookupErr && !shown && code === prefilled && <Alert code={lookupErr} />}
      {shown && (
        <>
          <p className="gh-resource">{t("device.connects", { client: shown.client.name })}</p>
          <p className="gh-warning" role="note">
            {t("device.link_warning")}
          </p>
        </>
      )}
      <Form
        submit={t("continue")}
        onSubmit={async () => {
          if (shown) return go(shown.redirect);
          const r = await api.public<DeviceCodeResult>("/api/v1/device", { user_code: code });
          go(r.redirect);
        }}
      >
        <Field label={t("device.code")} value={code} onChange={setCode} autoComplete="off" autoFocus={!code} hint={t("device.code_hint")} />
      </Form>
    </Card>
  );
}

/** Approving a device, once signed in: what it will get, and a warning against phishing. */
export function DeviceApprove({ ix, id }: { ix: Interaction; id: string }) {
  const { t } = useUI();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const client = ix.client!;
  const user = ix.user!;
  const scopes = (ix.scopes ?? []).filter((s) => s !== "openid" || ix.scopes!.length === 1);

  async function decide(decision: "allow" | "deny") {
    setBusy(true);
    try {
      const r = await api.post<Redirect>(`/api/v1/interactions/${encodeURIComponent(id)}/device`, ix.csrf!, { decision });
      go(r.redirect);
    } catch (e) {
      setErr(e instanceof ApiError ? e.code : "server_error");
      setBusy(false);
    }
  }
  if (err) return <ErrorPage code={err} />;

  return (
    <Card>
      <h1>{t("device.approve_title", { client: client.name })}</h1>
      <p className="gh-muted">{t("consent.signed_in_as", { name: user.email || user.name || user.id })}</p>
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
      <p className="gh-warning" role="note">
        {t("device.warning", { client: client.name })}
      </p>
      <div className="gh-actions">
        <button className="gh-button gh-button-secondary" disabled={busy} onClick={() => decide("deny")}>
          {t("device.deny")}
        </button>
        <button className="gh-button gh-button-primary" disabled={busy} onClick={() => decide("allow")}>
          {t("device.allow")}
        </button>
      </div>
    </Card>
  );
}
