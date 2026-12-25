import { useState } from "react";
import { Card, useUI } from "../App";
import { api, basePath, go, type Interaction, type LocalOptions, type LoginStep } from "../api";
import { passkeyGet, passkeysSupported, type PasskeyRequest } from "../passkey";
import { Alert, Btn, Divider, errorCode, Field, Form, KeyIcon, LinkButton, Muted, Stack, TextLink } from "../ui";
import { useCaptcha, withCaptcha, type CaptchaFlow, type CaptchaSettings } from "../captcha";

/** The login page: providers, password, passkey; then a second factor or "check your email". */
export function Login({ ix, id }: { ix: Interaction; id: string }) {
  const { t } = useUI();
  const [step, setStep] = useState<LoginStep>(ix.stage === "mfa" ? { stage: "mfa", methods: ix.methods } : {});
  const [byEmail, setByEmail] = useState(false);
  const [email, setEmail] = useState("");
  const csrf = ix.csrf!;
  const path = `/api/v1/interactions/${encodeURIComponent(id)}`;
  const after = (s: LoginStep) => (s.redirect ? go(s.redirect) : setStep(s));

  if (step.stage) return <NextStep ix={ix} step={step} email={email} path={path} onDone={after} onBack={() => (setStep({}), setByEmail(false))} />;

  const local = ix.local;
  const providers = ix.providers ?? [];
  const showPasskey = ix.passkeys && passkeysSupported();
  return (
    <Card
      title={ix.reauth ? t("login.reauth") : t("login.title")}
      description={ix.client ? t("login.subtitle", { client: ix.client.name }) : t("login.subtitle_plain")}
    >
      {(showPasskey || providers.length > 0) && (
        <Stack>
          {providers.map((p) => (
            <Btn key={p.id} asChild block className="gh-button-provider">
              <a href={p.login_url} data-provider={p.id}>
                {t("login.provider", { provider: p.name })}
              </a>
            </Btn>
          ))}
          {showPasskey && <PasskeyButton path={path} csrf={csrf} onDone={after} />}
        </Stack>
      )}
      {(showPasskey || providers.length > 0) && local?.enabled && <Divider>{t("login.or")}</Divider>}
      {local?.enabled &&
        (byEmail ? (
          <EmailCodeForm email={email} setEmail={setEmail} path={path} csrf={csrf} onDone={after} captcha={ix.captcha} local={local} />
        ) : (
          <PasswordForm path={path} csrf={csrf} onDone={after} forgot={local.forgot} directory={!!local.directory} captcha={ix.captcha} />
        ))}
      {local?.email_code && (
        <p className="gh-center text-center text-sm">
          <LinkButton onClick={() => setByEmail(!byEmail)}>{byEmail ? t("email_code.back") : t("login.email_code")}</LinkButton>
        </p>
      )}
      {local?.signup && !ix.reauth && (
        <p className="gh-center text-center text-sm text-muted-foreground">
          {t("login.new_here")} <TextLink href={`${basePath}/ui/signup?i=${encodeURIComponent(id)}`}>{t("login.signup")}</TextLink>
        </p>
      )}
    </Card>
  );
}

/** What follows the first step of signing in (or up): a second factor, the emailed code, or "check your email". */
export function NextStep(props: { ix: Interaction; step: LoginStep; email: string; path: string; onDone: (s: LoginStep) => void; onBack: () => void }) {
  const { ix, step, email, path, onDone } = props;
  const { t } = useUI();
  const csrf = ix.csrf!;
  if (step.stage === "mfa") return <MFA methods={step.methods ?? []} stepUp={ix.step_up} path={path} csrf={csrf} onDone={onDone} />;
  if (step.stage === "email_code")
    return (
      <EmailCodeEntry
        email={email}
        link={!!step.link}
        signup={!!ix.local?.email_signup}
        path={path}
        csrf={csrf}
        onDone={onDone}
        onBack={props.onBack}
        resend={() => api.post<LoginStep>(`${path}/email-code`, csrf, { email })}
      />
    );
  return <Card title={t("check_email.title")} description={t("check_email.body")} />;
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
    >
      {props.directory ? (
        <Field label={t("login.username")} value={email} onChange={setEmail} autoComplete="username webauthn" autoFocus />
      ) : (
        <Field label={t("login.email")} type="email" value={email} onChange={setEmail} autoComplete="username webauthn" autoFocus inputMode="email" />
      )}
      <Field
        label={t("login.password")}
        type="password"
        value={password}
        onChange={setPassword}
        autoComplete="current-password"
        aside={forgot && <TextLink href={`${basePath}/ui/forgot`}>{t("login.forgot")}</TextLink>}
      />
      {captcha.element}
    </Form>
  );
}

/** The captcha that guards asking for a code: sign-up's, where only that is guarded and the code can make an account. */
function codeCaptcha(local: LocalOptions, captcha?: CaptchaSettings): CaptchaFlow {
  return local.email_signup && !captcha?.guarded.includes("email_code") ? "signup" : "email_code";
}

/** Asks for a sign-in code (and link) by email. */
export function EmailCodeForm(props: {
  email: string;
  setEmail: (v: string) => void;
  path: string;
  csrf: string;
  onDone: (s: LoginStep) => void;
  captcha?: CaptchaSettings;
  local: LocalOptions;
}) {
  const { t } = useUI();
  const captcha = useCaptcha(props.captcha, codeCaptcha(props.local, props.captcha));
  return (
    <Form
      submit={t("email_code.send")}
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
  /** Someone new may have been sent a code too. */
  signup: boolean;
  path: string;
  csrf: string;
  onDone: (s: LoginStep) => void;
  onBack: () => void;
  resend: () => Promise<unknown>;
}) {
  const { t } = useUI();
  const [code, setCode] = useState("");
  const [note, setNote] = useState<string>();
  const body = (props.signup ? "email_code.signup_body" : "email_code.body") + (props.link ? "_link" : "");
  return (
    <Card title={t("email_code.title")} description={t(body, { email: props.email })}>
      <Alert code={note} kind="info" />
      <Form submit={t(props.signup ? "continue" : "email_code.submit")} onSubmit={async () => props.onDone(await api.post<LoginStep>(`${props.path}/email-code/verify`, props.csrf, { code }))}>
        <Field label={t("mfa.code")} value={code} onChange={setCode} autoComplete="one-time-code" inputMode="numeric" autoFocus />
      </Form>
      <Stack className="items-center text-sm">
        <LinkButton onClick={() => props.resend().then(() => setNote(props.signup ? "email_code.signup_resent" : "email_code.resent"), () => setNote(undefined))}>{t("email_code.resend")}</LinkButton>
        <LinkButton onClick={props.onBack}>{t("email_code.back")}</LinkButton>
      </Stack>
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
      <Btn className="gh-button-provider" block type="button" disabled={busy} onClick={run}>
        <KeyIcon />
        {label ?? t("login.passkey")}
      </Btn>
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
    <Card title={t("mfa.title")} description={stepUp && t("mfa.step_up")}>
      {method === "passkey" ? (
        <Stack>
          <PasskeyButton path={path} csrf={csrf} onDone={onDone} />
        </Stack>
      ) : sends && !sent ? (
        <Form
          submit={t("mfa.send")}
          onSubmit={async () => {
            await api.post(`${path}/mfa/send`, csrf, { method });
            setSent(true);
          }}
        >
          <Muted>{t(methodHint[method])}</Muted>
        </Form>
      ) : (
        <Form submit={t("mfa.verify")} onSubmit={async () => onDone(await api.post<LoginStep>(`${path}/mfa`, csrf, { method, code }))}>
          <Muted>{t(methodHint[method] ?? "mfa.recovery")}</Muted>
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
        <Stack className="items-center text-sm">
          {others.map((m) => (
            <LinkButton key={m} onClick={() => (setMethod(m), setCode(""), setSent(false))}>
              {t(methodSwitch[m] ?? "mfa.use_recovery")}
            </LinkButton>
          ))}
        </Stack>
      )}
    </Card>
  );
}
