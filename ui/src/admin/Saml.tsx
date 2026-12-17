import { useUI } from "../App";
import type { SAMLServiceProvider } from "./adminApi";
import { Pending, Table, useConsole, useLoad } from "./Console";
import { PageHeader } from "./components";

/** SAML: the realm's identity provider and its service providers (read-only: they are configured in the YAML). */
export function Saml() {
  const { t } = useUI();
  const { api } = useConsole();
  const { data, err } = useLoad(() => api.saml());
  const flags = (sp: SAMLServiceProvider) =>
    (
      [
        [sp.sign_assertion, "sign_assertion"],
        [sp.sign_response, "sign_response"],
        [sp.encrypt_assertion, "encrypt"],
        [sp.want_authn_requests_signed, "want_signed"],
        [sp.allow_idp_initiated, "idp_initiated"],
      ] as const
    )
      .filter(([on]) => on)
      .map(([, key]) => t(`admin.saml.flag.${key}`))
      .join(", ");
  return (
    <>
      <PageHeader title={t("admin.nav.saml")} />
      {!data ? (
        <Pending err={err} />
      ) : !data.enabled ? (
        <p className="gh-muted">{t("admin.saml.off")}</p>
      ) : (
        <>
          <p className="gh-small">
            {t("admin.saml.entity_id")}: <span className="gh-admin-mono">{data.entity_id}</span>
            <br />
            {t("admin.saml.metadata")}: <span className="gh-admin-mono">{data.metadata_url}</span>
          </p>
          <p className="gh-muted gh-small">{t("admin.saml.configured")}</p>
          <Table
            head={[t("admin.col.service_provider"), t("admin.col.acs"), t("admin.saml.metadata"), t("admin.col.name_id"), t("admin.col.attributes"), t("admin.col.options")]}
            rows={data.service_providers.map((sp) => [
              <>
                {sp.name && <div>{sp.name}</div>}
                <span className="gh-admin-mono gh-small">{sp.entity_id}</span>
              </>,
              <>
                {sp.acs_urls.map((u) => (
                  <div key={u} className="gh-admin-mono gh-small">
                    {u}
                  </div>
                ))}
              </>,
              sp.metadata === "file" || sp.metadata === "config" ? t(`admin.saml.metadata.${sp.metadata}`) : <span className="gh-admin-mono gh-small">{sp.metadata}</span>,
              t(`admin.saml.name_id.${sp.name_id_format}`),
              sp.attributes.join(", "),
              <span className="gh-small">{flags(sp)}</span>,
            ])}
            empty={t("admin.saml.none")}
          />
        </>
      )}
    </>
  );
}
