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
  const [byEmail, setByEmail] = useState(false);
  const [email, setEmail] = useState("");
  const csrf = ix.csrf!;
  const path = `/api/v1/interactions/${encodeURIComponent(id)}`;
  const after = (s: LoginStep) => (s.redirect ? go(s.redirect) : setStep(s));

  if (step.stage === "mfa") return <MFA methods={step.methods ?? []} stepUp={ix.step_up} path={path} csrf={csrf} onDone={after} />;
  if (step.stage === "email_code")
    return (
      <EmailCodeEntry
        email={email}
        link={!!step.link}
        path={path}
        csrf={csrf}
        onDone={after}
        onBack={() => (setStep({}), setByEmail(false))}
        resend={() => api.post<LoginStep>(`${path}/email-code`, csrf, { email })}
      />
    );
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
      {local?.enabled &&
        (byEmail ? (
          <EmailCodeForm email={email} setEmail={setEmail} path={path} csrf={csrf} onDone={after} captcha={ix.captcha} />
        ) : (
          <PasswordForm path={path} csrf={csrf} onDone={after} forgot={local.forgot} directory={!!local.directory} captcha={ix.captcha} />
        ))}
      {local?.email_code && (
        <p className="gh-center gh-small">
          <button type="button" className="gh-link" onClick={() => setByEmail(!byEmail)}>
            {byEmail ? t("email_code.back") : t("login.email_code")}
          </button>
        </p>
      )}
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

function PasswordForm(props: {
  path: string;
  csrf: string;
  onDone: (s: LoginStep) => void;
  forgot: boolean;
  directory: boolean;
  captcha?: CaptchaSettings;
}) {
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
      {props.directory ? (
        <Field label={t("login.username")} value={email} onChange={setEmail} autoComplete="username webauthn" autoFocus />
      ) : (
        <Field label={t("login.email")} type="email" value={email} onChange={setEmail} autoComplete="username webauthn" autoFocus inputMode="email" />
      )}
      <Field label={t("login.password")} type="password" value={password} onChange={setPassword} autoComplete="current-password" />
      {captcha.element}
    </Form>
  );
}

/** Asks for a sign-in code (and link) by email. */
function EmailCodeForm(props: {
  email: string;
  setEmail: (v: string) => void;
  path: string;
  csrf: string;
  onDone: (s: LoginStep) => void;
  captcha?: CaptchaSettings;
}) {
  const { t } = useUI();
  const captcha = useCaptcha(props.captcha, "email_code");
  return (
    <Form
      submit={t("forgot.submit")}
      onSubmit={async () =>
        props.onDone(await withCaptcha(captcha, (token) => api.post<LoginStep>(`${props.path}/email-code`, props.csrf, { email: props.email, captcha: token || undefined })))
      }
    >
      <Field label={t("login.email")} type="email" value={props.email} onChange={props.setEmail} autoComplete="username" autoFocus inputMode="email" />
      {captcha.element}
    </Form>
  );
}

/** Where the emailed code is typed in. */
function EmailCodeEntry(props: {
  email: string;
  link: boolean;
  path: string;
  csrf: string;
  onDone: (s: LoginStep) => void;
  onBack: () => void;
  resend: () => Promise<unknown>;
}) {
  const { t } = useUI();
  const [code, setCode] = useState("");
  const [note, setNote] = useState<string>();
  return (
    <Card>
      <h1>{t("email_code.title")}</h1>
      <p className="gh-muted">{t(props.link ? "email_code.body_link" : "email_code.body", { email: props.email })}</p>
      <Alert code={note} kind="info" />
      <Form submit={t("email_code.submit")} onSubmit={async () => props.onDone(await api.post<LoginStep>(`${props.path}/email-code/verify`, props.csrf, { code }))}>
        <Field label={t("mfa.code")} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" autoFocus />
      </Form>
      <div className="gh-stack gh-small">
        <button type="button" className="gh-link" onClick={() => props.resend().then(() => setNote("email_code.resent"), () => setNote(undefined))}>
          {t("email_code.resend")}
        </button>
        <button type="button" className="gh-link" onClick={props.onBack}>
          {t("email_code.back")}
        </button>
      </div>
    </Card>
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

const methodHint: Record<string, string> = { totp: "mfa.totp", recovery: "mfa.recovery", email: "mfa.email", sms: "mfa.sms" };
const methodSwitch: Record<string, string> = {
  totp: "mfa.use_totp",
  passkey: "mfa.use_passkey",
  recovery: "mfa.use_recovery",
  email: "mfa.use_email",
  sms: "mfa.use_sms",
};

function MFA({ methods, stepUp, path, csrf, onDone }: { methods: string[]; stepUp?: boolean; path: string; csrf: string; onDone: (s: LoginStep) => void }) {
  const { t } = useUI();
  const [method, setMethod] = useState(["totp", "passkey", "sms", "email"].find((m) => methods.includes(m)) ?? "recovery");
  const [code, setCode] = useState("");
  // Codes by email or text message are sent when asked for.
  const [sent, setSent] = useState(false);
  const others = methods.filter((m) => m !== method);
  const sends = method === "email" || method === "sms";
  return (
    <Card>
      <h1>{t("mfa.title")}</h1>
      {stepUp && <p className="gh-muted">{t("mfa.step_up")}</p>}
      {method === "passkey" ? (
        <div className="gh-stack">
          <PasskeyButton path={path} csrf={csrf} onDone={onDone} />
        </div>
      ) : sends && !sent ? (
        <Form
          submit={t("mfa.send")}
          onSubmit={async () => {
            await api.post(`${path}/mfa/send`, csrf, { method });
            setSent(true);
          }}
        >
          <p className="gh-muted">{t(methodHint[method])}</p>
        </Form>
      ) : (
        <Form submit={t("mfa.verify")} onSubmit={async () => onDone(await api.post<LoginStep>(`${path}/mfa`, csrf, { method, code }))}>
          <p className="gh-muted">{t(methodHint[method] ?? "mfa.recovery")}</p>
          <Field
            label={t("mfa.code")}
            value={code}
            onChange={setCode}
            autoComplete="one-time-code"
            inputMode={method === "recovery" ? "text" : "numeric"}
            autoFocus
          />
        </Form>
      )}
      {others.length > 0 && (
        <div className="gh-stack gh-small">
          {others.map((m) => (
            <button key={m} type="button" className="gh-link" onClick={() => (setMethod(m), setCode(""), setSent(false))}>
              {t(methodSwitch[m] ?? "mfa.use_recovery")}
            </button>
          ))}
        </div>
      )}
    </Card>
  );
}
