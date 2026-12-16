import { useEffect } from "react";
import { Card, useUI } from "../App";
import { basePath } from "../api";

export function LoggedOut() {
  const { t, setTheme } = useUI();
  useEffect(() => setTheme("default"), []);
  return (
    <Card>
      <h1>{t("logged_out.title")}</h1>
      <p className="gh-muted">{t("logged_out.body")}</p>
      <div className="gh-actions">
        <a className="gh-button gh-button-secondary" href={`${basePath}/account`}>
          {t("logged_out.account")}
        </a>
      </div>
    </Card>
  );
}
