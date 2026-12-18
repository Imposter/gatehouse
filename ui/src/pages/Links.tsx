import { useEffect, useState } from "react";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, basePath, go, linkToken, type PasswordPolicy, type Redirect, type UIConfig } from "../api";
import { useCaptcha, withCaptcha } from "../captcha";
import { Btn, CardActions, Field, Form, Muted, passwordHint } from "../ui";
import { ErrorPage } from "./ErrorPage";

/** Pages reached from email links and the forgot-password form. */

export function Forgot() {
  const { t, setTheme } = useUI();
  const [email, setEmail] = useState("");
  const [result, setResult] = useState<"sent" | "no_email">();
  const [cfg, setCfg] = useState<UIConfig>();
  const captcha = useCaptcha(cfg?.captcha, "password_forgot");
  useEffect(() => {
    setTheme("default");
    api.get<UIConfig>("/api/v1/config").then(setCfg, () => {});
  }, []);
  if (result)
    return (
      <Card title={t("forgot.title")} description={<span role="status">{t(result === "sent" ? "forgot.sent" : "forgot.no_email")}</span>}>
        <CardActions>
          <Btn asChild>
            <a href={`${basePath}/account`}>{t("logged_out.account")}</a>
          </Btn>
        </CardActions>
      </Card>
    );
  return (
    <Card title={t("forgot.title")} description={t("forgot.body")}>
      <Form
        submit={t("forgot.submit")}
        onSubmit={async () => {
          const r = await withCaptcha(captcha, (token) => api.public<{ email: boolean }>("/api/v1/password/forgot", { email, captcha: token || undefined }));
          setResult(r.email ? "sent" : "no_email");
        }}
      >
        <Field label={t("login.email")} type="email" value={email} onChange={setEmail} autoComplete="email" autoFocus inputMode="email" />
        {captcha.element}
      </Form>
    </Card>
  );
}

interface LinkInfo {
  kind: "reset" | "invite" | "verify" | "email_change";
  email: string;
  name?: string;
  password_min_length: number;
  password_policy: PasswordPolicy;
}

export function Reset() {
  const { t, setTheme } = useUI();
  const token = linkToken();
  const [info, setInfo] = useState<LinkInfo>();
  const [err, setErr] = useState<string>();
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  useEffect(() => {
    setTheme("default");
    api.public<LinkInfo>("/api/v1/links/inspect", { token }).then(
      (i) => {
        setInfo(i);
        setName(i.name ?? "");
      },
      (e) => setErr(e instanceof ApiError ? e.code : "server_error"),
    );
  }, []);
  if (err || !token) return <ErrorPage code={err ?? "expired"} />;
  if (!info) return <Loading />;
  const invite = info.kind === "invite";
  return (
    <Card title={t(invite ? "invite.title" : "reset.title")} description={info.email}>
      <Form
        submit={t("reset.submit")}
        onSubmit={async () => {
          const r = await api.public<Redirect>("/api/v1/password/reset", { token, password, name });
          go(r.redirect);
        }}
      >
        {/* A hidden username field lets password managers save the new password correctly. */}
        <input className="gh-hidden sr-only" type="email" autoComplete="username" value={info.email} readOnly tabIndex={-1} aria-hidden="true" />
        {invite && <Field label={t("signup.name")} value={name} onChange={setName} autoComplete="name" required={false} />}
        <Field
          label={t("account.password_new")}
          type="password"
          value={password}
          onChange={setPassword}
          autoComplete="new-password"
          minLength={info.password_policy.min_length}
          maxLength={info.password_policy.max_length}
          hint={passwordHint(t, info.password_policy)}
          autoFocus
        />
      </Form>
    </Card>
  );
}

// A confirmation link's token, kept in this tab while it signs in from the link (the
// sign-in comes back to /ui/verify without it).
const pendingKey = "gh_confirm_token";

export function Verify() {
  const { t, setTheme } = useUI();
  const token = linkToken() || sessionStorage.getItem(pendingKey) || "";
  const [info, setInfo] = useState<LinkInfo & { confirm?: "session" | "password" | "login"; account?: string }>();
  const [err, setErr] = useState<string>();
  const [password, setPassword] = useState("");
  const [target, setTarget] = useState<string>();
  useEffect(() => {
    setTheme("default");
    if (!token) return setErr("expired");
    // Only look at the link here: confirming takes a click (and, if needed, the password),
    // so a mail scanner opening the page confirms nothing.
    api.public<LinkInfo & { confirm?: "session" | "password" | "login" }>("/api/v1/links/inspect", { token }).then(
      setInfo,
      (e) => {
        sessionStorage.removeItem(pendingKey); // a dead link: don't keep its token
        setErr(e instanceof ApiError ? e.code : "server_error");
      },
    );
  }, []);
  if (err) return <ErrorPage code={err} />;
  if (!info) return <Loading />;
  if (target)
    return (
      <Card title={t("verify.done")}>
        <CardActions>
          <Btn tone="primary" asChild>
            <a href={target}>{t("continue")}</a>
          </Btn>
        </CardActions>
      </Card>
    );
  const change = info.kind === "email_change";
  if (info.confirm === "login")
    return (
      <Card
        title={t(change ? "verify.change_title" : "verify.title")}
        description={t(change ? "verify.sign_in_first_change" : "verify.sign_in_first", { email: info.email })}
      >
        <CardActions>
          {change ? (
            <Btn tone="primary" asChild>
              <a href={`${basePath}/account`}>{t("login.submit")}</a>
            </Btn>
          ) : (
            // Sign in from the link, then come back here to confirm.
            <Btn
              tone="primary"
              onClick={() =>
                api.public<Redirect>("/api/v1/email/verify/login", { token }).then(
                  (r) => {
                    sessionStorage.setItem(pendingKey, token);
                    window.location.assign(r.redirect);
                  },
                  () => setErr("expired"),
                )
              }
            >
              {t("login.submit")}
            </Btn>
          )}
        </CardActions>
      </Card>
    );
  return (
    <Card title={t(change ? "verify.change_title" : "verify.title")} description={t(change ? "verify.change_body" : "verify.body", { email: info.email })}>
      {info.account && <Muted>{t(change ? "verify.change_account" : "verify.signed_in_as", { account: info.account })}</Muted>}
      <Form
        submit={t("verify.confirm")}
        onSubmit={async () => {
          const r = await api.public<Redirect>("/api/v1/email/verify", { token, password });
          sessionStorage.removeItem(pendingKey);
          setTarget(r.redirect);
        }}
      >
        {info.confirm === "password" && (
          <>
            <Muted>{t("verify.password")}</Muted>
            <Field label={t("login.password")} type="password" value={password} onChange={setPassword} autoComplete="current-password" autoFocus />
          </>
        )}
      </Form>
    </Card>
  );
}
