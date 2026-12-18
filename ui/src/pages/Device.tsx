import { useEffect, useState } from "react";
import { Card, useUI } from "../App";
import { api, ApiError, go, type Client, type Interaction, type Redirect, type UIConfig } from "../api";
import { useCaptcha, withCaptcha } from "../captcha";
import { ErrorPage } from "./ErrorPage";
import { Alert, Btn, CardActions, errorCode, Field, Form, scopeAsk, ScopeList, Warning } from "../ui";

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
  const [cfg, setCfg] = useState<UIConfig>();
  const captcha = useCaptcha(cfg?.captcha, "device_code");
  useEffect(() => setTheme("default"), []);
  useEffect(() => {
    if (done) return;
    let live = true;
    api
      .get<UIConfig>("/api/v1/config")
      .catch(() => ({}) as UIConfig)
      .then((c) => {
        if (!live) return;
        setCfg(c);
        // A code that came in the link is looked up at once, unless that needs a captcha:
        // then it is looked up when the user continues.
        if (!prefilled || c.captcha?.required.includes("device_code")) return;
        return api
          .public<DeviceCodeResult>("/api/v1/device", { user_code: prefilled })
          .then((result) => live && setFound({ code: prefilled, result }));
      })
      .catch((e) => live && setLookupErr(errorCode(e)));
    return () => {
      live = false;
    };
  }, []);
  if (done === "approved" || done === "denied")
    return (
      <Card title={t(`device.${done}_title`)} description={<span role="status">{t(`device.${done}_body`)}</span>} />
    );
  const shown = found && found.code === code ? found.result : undefined;
  return (
    <Card title={t("device.title")} description={t("device.body")}>
      {lookupErr && !shown && code === prefilled && <Alert code={lookupErr} />}
      {shown && (
        <>
          <p className="gh-resource text-center font-medium">{t("device.connects", { client: shown.client.name })}</p>
          <Warning>{t("device.link_warning")}</Warning>
        </>
      )}
      <Form
        submit={t("continue")}
        onSubmit={async () => {
          if (shown) return go(shown.redirect);
          const r = await withCaptcha(captcha, (token) => api.public<DeviceCodeResult>("/api/v1/device", { user_code: code, captcha: token || undefined }));
          go(r.redirect);
        }}
      >
        <Field label={t("device.code")} value={code} onChange={setCode} autoComplete="off" autoFocus={!code} hint={t("device.code_hint")} />
        {captcha.element}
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
    <Card title={t("device.approve_title", { client: client.name })} description={t("consent.signed_in_as", { name: user.email || user.name || user.id })}>
      <ScopeList
        heading={t("consent.scopes_heading")}
        items={[...scopes.map((s) => scopeAsk(t, s)), ...(ix.resource ? [{ text: t("consent.resource", { resource: ix.resource.name }) }] : [])]}
      />
      <Warning>{t("device.warning", { client: client.name })}</Warning>
      <CardActions>
        <Btn disabled={busy} onClick={() => decide("deny")}>
          {t("device.deny")}
        </Btn>
        <Btn tone="primary" disabled={busy} onClick={() => decide("allow")}>
          {t("device.allow")}
        </Btn>
      </CardActions>
    </Card>
  );
}
