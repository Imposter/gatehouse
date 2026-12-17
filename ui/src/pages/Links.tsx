import { useEffect, useState } from "react";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, basePath, go, linkToken, type PasswordPolicy, type Redirect, type UIConfig } from "../api";
import { useCaptcha, withCaptcha } from "../captcha";
import { Field, Form, passwordHint } from "../ui";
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
      <Card>
        <h1>{t("forgot.title")}</h1>
        <p className="gh-muted" role="status">
          {t(result === "sent" ? "forgot.sent" : "forgot.no_email")}
        </p>
        <div className="gh-actions">
          <a className="gh-button gh-button-secondary" href={`${basePath}/account`}>
            {t("logged_out.account")}
          </a>
        </div>
      </Card>
    );
  return (
    <Card>
      <h1>{t("forgot.title")}</h1>
      <p className="gh-muted">{t("forgot.body")}</p>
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
    <Card>
      <h1>{t(invite ? "invite.title" : "reset.title")}</h1>
      <p className="gh-muted">{info.email}</p>
      <Form
        submit={t("reset.submit")}
        onSubmit={async () => {
          const r = await api.public<Redirect>("/api/v1/password/reset", { token, password, name });
          go(r.redirect);
        }}
      >
        {/* A hidden username field lets password managers save the new password correctly. */}
        <input className="gh-hidden" type="email" autoComplete="username" value={info.email} readOnly tabIndex={-1} aria-hidden="true" />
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
      <Card>
        <h1>{t("verify.done")}</h1>
        <div className="gh-actions">
          <a className="gh-button gh-button-primary" href={target}>
            {t("continue")}
          </a>
        </div>
      </Card>
    );
  const change = info.kind === "email_change";
  if (info.confirm === "login")
    return (
      <Card>
        <h1>{t(change ? "verify.change_title" : "verify.title")}</h1>
        <p className="gh-muted">{t(change ? "verify.sign_in_first_change" : "verify.sign_in_first", { email: info.email })}</p>
        <div className="gh-actions">
          {change ? (
            <a className="gh-button gh-button-primary" href={`${basePath}/account`}>
              {t("login.submit")}
            </a>
          ) : (
            // Sign in from the link, then come back here to confirm.
            <button
              className="gh-button gh-button-primary"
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
            </button>
          )}
        </div>
      </Card>
    );
  return (
    <Card>
      <h1>{t(change ? "verify.change_title" : "verify.title")}</h1>
      <p className="gh-muted">{t(change ? "verify.change_body" : "verify.body", { email: info.email })}</p>
      {info.account && (
        <p className="gh-muted gh-small">{t(change ? "verify.change_account" : "verify.signed_in_as", { account: info.account })}</p>
      )}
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
            <p className="gh-muted gh-small">{t("verify.password")}</p>
            <Field label={t("login.password")} type="password" value={password} onChange={setPassword} autoComplete="current-password" autoFocus />
          </>
        )}
      </Form>
    </Card>
  );
}
