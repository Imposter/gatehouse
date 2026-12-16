import { Card, useUI } from "../App";
import type { Interaction } from "../api";

export function Login({ ix }: { ix: Interaction }) {
  const { t } = useUI();
  return (
    <Card>
      <h1>{t("login.title")}</h1>
      <p className="gh-muted">
        {ix.client ? t("login.subtitle", { client: ix.client.name }) : t("login.subtitle_plain")}
      </p>
      <div className="gh-stack">
        {ix.providers?.map((p) => (
          <a key={p.id} className="gh-button gh-button-provider" href={p.login_url} data-provider={p.id}>
            {t("login.provider", { provider: p.name })}
          </a>
        ))}
      </div>
    </Card>
  );
}
