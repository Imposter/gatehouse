import { useState } from "react";
import { Card, useUI } from "../App";
import { api, basePath, go, type Interaction, type LoginStep } from "../api";
import { passkeyGet, passkeysSupported, type PasskeyRequest } from "../passkey";
import { Alert, errorCode, Field, Form, KeyIcon } from "../ui";
import { useCaptcha, withCaptcha, type CaptchaSettings } from "../captcha";

/** The login page: providers, password, passkey; then a second factor or "check your email". */
export function Login({ ix, id }: { ix: Interaction; id: string }) {
  const { t } = useUI();
  const [step, setStep] = useState<LoginStep>(ix.stage === "mfa" ? { stage: "mfa", methods: ix.methods } : {});
  const csrf = ix.csrf!;
  const path = `/api/v1/interactions/${encodeURIComponent(id)}`;
  const after = (s: LoginStep) => (s.redirect ? go(s.redirect) : setStep(s));

  if (step.stage === "mfa") return <MFA methods={step.methods ?? []} path={path} csrf={csrf} onDone={after} />;
  if (step.stage === "check_email")
    return (
      <Card>
        <h1>{t("check_email.title")}</h1>
        <p className="gh-muted">{t("check_email.body")}</p>
      </Card>
    );

  const local = ix.local;
  const providers = ix.providers ?? [];
  const showPasskey = ix.passkeys && passkeysSupported();
  return (
    <Card>
      <h1>{ix.reauth ? t("login.reauth") : t("login.title")}</h1>
      <p className="gh-muted">
        {ix.client ? t("login.subtitle", { client: ix.client.name }) : t("login.subtitle_plain")}
      </p>
      {local?.enabled && <PasswordForm path={path} csrf={csrf} onDone={after} forgot={local.forgot} captcha={ix.captcha} />}
      {(showPasskey || providers.length > 0) && local?.enabled && <div className="gh-divider">{t("login.or")}</div>}
      <div className="gh-stack">
        {showPasskey && <PasskeyButton path={path} csrf={csrf} onDone={after} />}
        {providers.map((p) => (
          <a key={p.id} className="gh-button gh-button-provider" href={p.login_url} data-provider={p.id}>
            {t("login.provider", { provider: p.name })}
          </a>
        ))}
      </div>
      {local?.signup && !ix.reauth && (
        <p className="gh-center gh-small">
          <a href={`${basePath}/ui/signup?i=${encodeURIComponent(id)}`}>{t("login.signup")}</a>
        </p>
      )}
    </Card>
  );
}

function PasswordForm(props: { path: string; csrf: string; onDone: (s: LoginStep) => void; forgot: boolean; captcha?: CaptchaSettings }) {
  const { path, csrf, onDone, forgot } = props;
  const { t } = useUI();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const captcha = useCaptcha(props.captcha, "password_login");
  return (
    <Form
      submit={t("login.submit")}
      onSubmit={async () =>
        onDone(await withCaptcha(captcha, (token) => api.post<LoginStep>(`${path}/password`, csrf, { email, password, captcha: token || undefined })))
      }
      secondary={
        forgot && (
          <a className="gh-link gh-small gh-push" href={`${basePath}/ui/forgot`}>
            {t("login.forgot")}
          </a>
        )
      }
    >
      <Field label={t("login.email")} type="email" value={email} onChange={setEmail} autoComplete="username webauthn" autoFocus inputMode="email" />
      <Field label={t("login.password")} type="password" value={password} onChange={setPassword} autoComplete="current-password" />
      {captcha.element}
    </Form>
  );
}

function PasskeyButton({ path, csrf, onDone, label }: { path: string; csrf: string; onDone: (s: LoginStep) => void; label?: string }) {
  const { t } = useUI();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  async function run() {
    setBusy(true);
    setErr(undefined);
    try {
      const opts = await api.post<PasskeyRequest>(`${path}/passkey/begin`, csrf);
      const cred = await passkeyGet(opts);
      onDone(await api.post<LoginStep>(`${path}/passkey/finish`, csrf, cred));
    } catch (e) {
      setErr(errorCode(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <Alert code={err} />
      <button className="gh-button gh-button-provider" type="button" disabled={busy} onClick={run}>
        <KeyIcon />
        {label ?? t("login.passkey")}
      </button>
    </>
  );
}

function MFA({ methods, path, csrf, onDone }: { methods: string[]; path: string; csrf: string; onDone: (s: LoginStep) => void }) {
  const { t } = useUI();
  const [method, setMethod] = useState(methods.includes("totp") ? "totp" : methods.includes("passkey") ? "passkey" : "recovery");
  const [code, setCode] = useState("");
  const others = methods.filter((m) => m !== method);
  return (
    <Card>
      <h1>{t("mfa.title")}</h1>
      {method === "passkey" ? (
        <div className="gh-stack">
          <PasskeyButton path={path} csrf={csrf} onDone={onDone} />
        </div>
      ) : (
        <Form submit={t("mfa.verify")} onSubmit={async () => onDone(await api.post<LoginStep>(`${path}/mfa`, csrf, { method, code }))}>
          <p className="gh-muted">{method === "totp" ? t("mfa.totp") : t("mfa.recovery")}</p>
          <Field
            label={t("mfa.code")}
            value={code}
            onChange={setCode}
            autoComplete="one-time-code"
            inputMode={method === "totp" ? "numeric" : "text"}
            autoFocus
          />
        </Form>
      )}
      {others.length > 0 && (
        <div className="gh-stack gh-small">
          {others.map((m) => (
            <button key={m} type="button" className="gh-link" onClick={() => (setMethod(m), setCode(""))}>
              {t(m === "totp" ? "mfa.use_totp" : m === "passkey" ? "mfa.use_passkey" : "mfa.use_recovery")}
            </button>
          ))}
        </div>
      )}
    </Card>
  );
}
