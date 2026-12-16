import { useEffect } from "react";
import { Card, useUI } from "../App";

const known = new Set([
  "expired", "wrong_browser", "invalid_client", "invalid_redirect_uri", "invalid_request",
  "access_denied", "login_failed", "csrf", "login_cancelled", "upstream_unavailable", "rate_limited", "server_error", "not_found",
]);

export function ErrorPage({ code }: { code: string }) {
  const { t, theme, setTheme } = useUI();
  useEffect(() => {
    if (!theme) setTheme("default");
  }, []);
  const c = known.has(code) ? code : "server_error";
  return (
    <Card>
      <h1>{t("error.title")}</h1>
      <p className="gh-muted" role="alert">
        {t(`error.${c}`)}
      </p>
    </Card>
  );
}
