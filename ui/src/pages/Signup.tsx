import { useEffect, useState } from "react";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, basePath, go, type Interaction, type LoginStep } from "../api";
import { Field, Form, LinkButton, passwordHint, TextLink } from "../ui";
import { useCaptcha, withCaptcha } from "../captcha";
import { ErrorPage } from "./ErrorPage";
import { EmailCodeForm, NextStep } from "./Login";
import { AttributeInputs, attributeValues, type AttributeDrafts } from "../attributes";

/** The sign-up page: an emailed code alone where that is enough (local.email_code.signup), or a password. */
export function Signup() {
  const { t, setTheme } = useUI();
  const id = new URLSearchParams(window.location.search).get("i") ?? "";
  const [ix, setIx] = useState<Interaction>();
  const [err, setErr] = useState<string>();
  const [step, setStep] = useState<LoginStep>({});
  const [byPassword, setByPassword] = useState(false);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [attrs, setAttrs] = useState<AttributeDrafts>({});
  const captcha = useCaptcha(ix?.captcha, "signup");
  useEffect(() => {
    if (!id) {
      go(`${basePath}/account?signup=1`);
      return;
    }
    api.get<Interaction>(`/api/v1/interactions/${encodeURIComponent(id)}`).then(
      (x) => {
        setTheme(x.theme);
        setIx(x);
      },
      (e) => {
        setTheme("default");
        setErr(e instanceof ApiError ? e.code : "server_error");
      },
    );
  }, [id]);
  if (err) return <ErrorPage code={err} />;
  if (!ix) return <Loading />;
  if (!ix.local?.signup) return <ErrorPage code="signup_closed" />;
  const path = `/api/v1/interactions/${encodeURIComponent(id)}`;
  const after = (s: LoginStep) => (s.redirect ? go(s.redirect) : setStep(s));
  if (step.stage) return <NextStep ix={ix} step={step} email={email} path={path} onDone={after} onBack={() => setStep({})} />;
  const domains = ix.local.signup_domains ?? [];
  const byCode = !!ix.local.email_signup && !byPassword;
  return (
    <Card title={t("signup.title")} description={domains.length > 0 && t("signup.domains", { domains: domains.join(", ") })}>
      {byCode ? (
        <EmailCodeForm email={email} setEmail={setEmail} path={path} csrf={ix.csrf!} onDone={after} captcha={ix.captcha} local={ix.local} />
      ) : (
        <Form
          submit={t("signup.submit")}
          onSubmit={async () =>
            after(
              await withCaptcha(captcha, (token) =>
                api.post<LoginStep>(`${path}/signup`, ix.csrf!, {
                  name,
                  email,
                  password,
                  attributes: attributeValues(ix.signup_attributes ?? [], attrs),
                  captcha: token || undefined,
                }),
              ),
            )
          }
        >
          <Field label={t("signup.name")} value={name} onChange={setName} autoComplete="name" autoFocus required={false} />
          <Field label={t("login.email")} type="email" value={email} onChange={setEmail} autoComplete="email" inputMode="email" />
          <Field
            label={t("login.password")}
            type="password"
            value={password}
            onChange={setPassword}
            autoComplete="new-password"
            minLength={ix.local.password_policy.min_length}
            maxLength={ix.local.password_policy.max_length}
            hint={passwordHint(t, ix.local.password_policy)}
          />
          <AttributeInputs fields={ix.signup_attributes ?? []} drafts={attrs} onChange={setAttrs} signup />
          {captcha.element}
        </Form>
      )}
      {ix.local.email_signup && (
        <p className="gh-center text-center text-sm">
          <LinkButton onClick={() => setByPassword(!byPassword)}>{t(byPassword ? "signup.use_code" : "signup.use_password")}</LinkButton>
        </p>
      )}
      <p className="gh-center text-center text-sm">
        <TextLink href={`${basePath}/ui/login?i=${encodeURIComponent(id)}`}>{t("signup.have_account")}</TextLink>
      </p>
    </Card>
  );
}
