import { useUI } from "../App";
import type { SAMLServiceProvider } from "./adminApi";
import { usePage, useRoute } from "./context";
import { link, linkWith } from "./route";
import { Badge, Button, CopyField, DataTable, EmptyState, Facts, Icon, ListToolbar, PageHeader, Panel, Pending, useLoad, type Column } from "./components";
import { replaceHash, SourceCell, useApps } from "./pages/appsShared";

// SAML: the realm's identity provider and the service providers it signs users in to. All
// of it is set in the configuration file (saml:), so these pages only show it. id is a
// service provider's entity ID, for its own page.

/** The options a service provider has on, as message keys. */
function flags(sp: SAMLServiceProvider): string[] {
  return (
    [
      [sp.sign_assertion, "sign_assertion"],
      [sp.sign_response, "sign_response"],
      [sp.encrypt_assertion, "encrypt"],
      [sp.want_authn_requests_signed, "want_signed"],
      [sp.allow_idp_initiated, "idp_initiated"],
    ] as const
  )
    .filter(([on]) => on)
    .map(([, key]) => `admin.saml.flag.${key}`);
}

export function Saml({ id }: { id?: string }) {
  const { t } = useUI();
  const apps = useApps();
  const { query } = useRoute();
  const { data, err, reload } = useLoad(() => apps.saml());
  const sp = id ? data?.service_providers.find((x) => x.entity_id === id) : undefined;
  const title = id ? sp?.name || id : t("admin.apps.saml.title");
  usePage({
    title,
    crumbs: id
      ? [{ label: t("admin.nav.group.applications") }, { label: t("admin.apps.saml.title"), href: link("saml") }, { label: title }]
      : [{ label: t("admin.nav.group.applications") }, { label: title }],
  });
  if (!data) {
    return (
      <>
        <PageHeader title={title} />
        <Pending err={err} onRetry={reload} />
      </>
    );
  }
  if (id) return sp ? <ServiceProvider sp={sp} /> : <EmptyState title={t("error.not_found")} action={<a href={link("saml")}>{t("admin.apps.saml.title")}</a>} />;
  if (!data.enabled) {
    return (
      <>
        <PageHeader title={title} subtitle={t("admin.apps.saml.subtitle")} />
        <Panel>
          <EmptyState title={t("admin.saml.off")} body={t("admin.apps.saml.off_body")} />
        </Panel>
      </>
    );
  }
  const q = (query.q ?? "").trim().toLowerCase();
  const rows = data.service_providers.filter((x) => !q || x.entity_id.toLowerCase().includes(q) || (x.name ?? "").toLowerCase().includes(q));
  const cols: Column<SAMLServiceProvider>[] = [
    {
      key: "sp",
      header: t("admin.col.service_provider"),
      width: "l",
      cell: (x) => (
        <span className="gh-admin-apps-name">
          <span>{x.name || x.entity_id}</span>
          {x.name && <span className="gh-admin-mono">{x.entity_id}</span>}
        </span>
      ),
    },
    { key: "acs", header: t("admin.col.acs"), hideOnPhone: true, cell: (x) => <span className="gh-admin-mono">{x.acs_urls[0] ?? "—"}{x.acs_urls.length > 1 ? ` +${x.acs_urls.length - 1}` : ""}</span> },
    { key: "metadata", header: t("admin.saml.metadata"), width: "s", hideOnPhone: true, cell: (x) => <Metadata value={x.metadata} /> },
    { key: "nameid", header: t("admin.col.name_id"), width: "s", cell: (x) => t(`admin.saml.name_id.${x.name_id_format}`) },
    {
      key: "options",
      header: t("admin.col.options"),
      hideOnPhone: true,
      cell: (x) => (
        <span className="gh-admin-apps-grants">
          {flags(x).map((k) => (
            <Badge key={k}>{t(k)}</Badge>
          ))}
        </span>
      ),
    },
  ];
  return (
    <>
      <PageHeader title={title} subtitle={t("admin.apps.saml.subtitle")} badges={<SourceCell source="config" />} />
      <Panel title={t("admin.apps.saml.idp")}>
        <div className="gh-admin-apps-grid">
          <CopyField label={t("admin.saml.entity_id")} value={data.entity_id ?? ""} hint={t("admin.apps.saml.entity_hint")} />
          <CopyField label={t("admin.apps.saml.metadata_url")} value={data.metadata_url ?? ""} hint={t("admin.apps.saml.metadata_hint")} />
        </div>
        {data.metadata_url && (
          <p>
            <a href={data.metadata_url} target="_blank" rel="noreferrer">
              {t("admin.apps.saml.open_metadata")}
            </a>
          </p>
        )}
      </Panel>
      <ListToolbar
        search={{ label: t("admin.apps.saml.search"), value: query.q ?? "", onChange: (v) => replaceHash(linkWith({ q: v.trim() ? v : undefined }, "saml")) }}
        count={t("admin.apps.count", { n: String(rows.length), what: t("admin.apps.saml.sps") })}
      />
      <Panel flush>
        <DataTable
          caption={t("admin.apps.saml.sps")}
          columns={cols}
          rows={rows}
          rowKey={(x) => x.entity_id}
          rowHref={(x) => link("saml", x.entity_id)}
          empty={
            <EmptyState
              title={q ? t("admin.apps.none_match") : t("admin.saml.none")}
              action={q ? <Button onClick={() => replaceHash(link("saml"))}>{t("admin.list.clear_filters")}</Button> : undefined}
            />
          }
        />
      </Panel>
      <p className="gh-admin-apps-note">
        <Icon name="lock" size={16} />
        <span>{t("admin.apps.saml.config_note")}</span>
      </p>
    </>
  );
}

function Metadata({ value }: { value: string }) {
  const { t } = useUI();
  return value === "file" || value === "config" ? <>{t(`admin.saml.metadata.${value}`)}</> : <span className="gh-admin-mono">{value}</span>;
}

/** One service provider: where assertions go, what they say, and how they are protected. */
function ServiceProvider({ sp }: { sp: SAMLServiceProvider }) {
  const { t } = useUI();
  const on = (v: boolean) => (v ? <Badge tone="success">{t("admin.apps.on")}</Badge> : <Badge>{t("admin.apps.off")}</Badge>);
  return (
    <>
      <PageHeader title={sp.name || sp.entity_id} subtitle={sp.name ? <span className="gh-admin-mono">{sp.entity_id}</span> : undefined} badges={<SourceCell source="config" />} />
      <Panel title={t("admin.apps.saml.sp")}>
        <Facts
          columns={2}
          items={[
            { label: t("admin.saml.entity_id"), value: sp.entity_id, mono: true },
            { label: t("admin.saml.metadata"), value: <Metadata value={sp.metadata} /> },
            { label: t("admin.col.name_id"), value: t(`admin.saml.name_id.${sp.name_id_format}`) },
            {
              label: t("admin.col.acs"),
              value: (
                <span className="gh-admin-apps-urls">
                  {sp.acs_urls.map((u) => (
                    <span key={u} className="gh-admin-mono">
                      {u}
                    </span>
                  ))}
                </span>
              ),
            },
          ]}
        />
      </Panel>
      <Panel title={t("admin.col.attributes")} note={t("admin.apps.saml.attributes_note")}>
        {sp.attributes.length ? (
          <ul className="gh-admin-taglist">
            {sp.attributes.map((a) => (
              <li key={a} className="gh-admin-mono">
                {a}
              </li>
            ))}
          </ul>
        ) : (
          <p className="gh-admin-muted">{t("admin.none")}</p>
        )}
      </Panel>
      <Panel title={t("admin.col.options")}>
        <Facts
          columns={2}
          items={[
            { label: t("admin.saml.flag.sign_assertion"), value: on(sp.sign_assertion) },
            { label: t("admin.saml.flag.sign_response"), value: on(sp.sign_response) },
            { label: t("admin.saml.flag.encrypt"), value: on(sp.encrypt_assertion) },
            { label: t("admin.saml.flag.want_signed"), value: on(sp.want_authn_requests_signed) },
            { label: t("admin.saml.flag.idp_initiated"), value: on(sp.allow_idp_initiated) },
          ]}
        />
      </Panel>
      <p className="gh-admin-apps-note">
        <Icon name="lock" size={16} />
        <span>{t("admin.apps.saml.config_note")}</span>
      </p>
    </>
  );
}
