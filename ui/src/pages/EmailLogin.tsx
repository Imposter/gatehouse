import { useEffect, useState } from "react";
import { Card, useUI } from "../App";
import { api, ApiError, go, linkToken, type LoginStep } from "../api";
import { ErrorPage } from "./ErrorPage";

/**
 * A sign-in link from an email. It signs in only in the browser that asked for it; anywhere
 * else the page says so and nothing happens (so a link someone else asked for can't sign
 * anyone in to their session).
 */
export function EmailLogin() {
  const { t, setTheme } = useUI();
  const [state, setState] = useState<"busy" | "other_browser">("busy");
  const [err, setErr] = useState<string>();
  useEffect(() => {
    setTheme("default");
    const token = linkToken();
    if (!token) {
      setErr("expired");
      return;
    }
    api.public<LoginStep>("/api/v1/email/login", { token }).then(
      (s) => (s.redirect ? go(s.redirect) : setState("other_browser")),
      (e) => setErr(e instanceof ApiError ? e.code : "server_error"),
    );
  }, []);
  if (err) return <ErrorPage code={err} />;
  if (state === "busy")
    return (
      <Card title={t("email_login.title")} description={<span aria-live="polite">{t("loading")}</span>} />
    );
  return (
    <Card title={t("email_login.other_browser_title")} description={<span role="status">{t("email_login.other_browser")}</span>} />
  );
}
