import { Card, useUI } from "../App";
import { basePath } from "../api";
import { Btn, CardActions } from "../ui";

export function LoggedOut() {
  const { t } = useUI();
  return (
    <Card title={t("logged_out.title")} description={t("logged_out.body")}>
      <CardActions>
        <Btn asChild>
          <a href={`${basePath}/account`}>{t("logged_out.account")}</a>
        </Btn>
      </CardActions>
    </Card>
  );
}
