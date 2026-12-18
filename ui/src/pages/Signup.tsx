import { useEffect, useState } from "react";
import { Card, Loading, useUI } from "../App";
import { api, ApiError, basePath, go, type Interaction, type LoginStep } from "../api";
import { Field, Form, passwordHint, TextLink } from "../ui";
import { useCaptcha, withCaptcha } from "../captcha";
import { ErrorPage } from "./ErrorPage";
import { AttributeInputs, attributeValues, type AttributeDrafts } from "../attributes";

export function Signup() {
  const { t, setTheme } = useUI();
  const id = new URLSearchParams(window.location.search).get("i") ?? "";
  const [ix, setIx] = useState<Interaction>();
  const [err, setErr] = useState<string>();
  const [done, setDone] = useState(false);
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
  if (done)
    return (
      <Card title={t("check_email.title")} description={t("check_email.body")} />
    );
  const domains = ix.local.signup_domains ?? [];
  return (
    <Card title={t("signup.title")} description={domains.length > 0 && t("signup.domains", { domains: domains.join(", ") })}>
      <Form
        submit={t("signup.submit")}
        onSubmit={async () => {
          const r = await withCaptcha(captcha, (token) =>
            api.post<LoginStep>(`/api/v1/interactions/${encodeURIComponent(id)}/signup`, ix.csrf!, {
              name,
              email,
              password,
              attributes: attributeValues(ix.signup_attributes ?? [], attrs),
              captcha: token || undefined,
            }),
          );
          if (r.redirect) go(r.redirect);
          else setDone(true);
        }}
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
      <p className="gh-center text-center text-sm">
        <TextLink href={`${basePath}/ui/login?i=${encodeURIComponent(id)}`}>{t("signup.have_account")}</TextLink>
      </p>
    </Card>
  );
}
