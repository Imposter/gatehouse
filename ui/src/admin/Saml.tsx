import { useUI } from "../App";
import type { SAMLServiceProvider } from "./adminApi";
import { usePage, useRoute } from "./context";
import { link, linkWith } from "./route";
import { Badge, BadgeList, Button, CopyField, DataTable, EmptyState, Facts, ListToolbar, PageHeader, Panel, Pending, useFormat, useLoad, type Column } from "./components";
import { AppsNote, formGrid, NameCell, replaceHash, SourceCell, useApps } from "./pages/appsShared";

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
  const f = useFormat();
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
    { key: "sp", header: t("admin.col.service_provider"), cell: (x) => <NameCell name={x.name} id={x.entity_id} /> },
    {
      key: "acs",
      header: t("admin.col.acs"),
      hideOnPhone: true,
      truncate: (x) => x.acs_urls.join("\n"),
      cell: (x) =>
        x.acs_urls.length ? (
          <span className="flex min-w-0 items-center gap-1.5">
            <span className="min-w-0 truncate font-mono text-[0.8125rem]">{x.acs_urls[0]}</span>
            {x.acs_urls.length > 1 && <Badge>+{f.number(x.acs_urls.length - 1)}</Badge>}
          </span>
        ) : undefined,
    },
    { key: "metadata", header: t("admin.saml.metadata"), hideOnPhone: true, truncate: (x) => x.metadata, cell: (x) => <Metadata value={x.metadata} /> },
    {
      key: "nameid",
      header: t("admin.col.name_id"),
      nowrap: true,
      cell: (x) => {
        const key = `admin.apps.saml.name_id_short.${x.name_id_format}`;
        const short = t(key);
        return <span title={f.nameId(x.name_id_format)}>{short === key ? f.nameId(x.name_id_format) : short}</span>;
      },
    },
    { key: "options", header: t("admin.col.options"), hideOnPhone: true, cell: (x) => (
        <span className="block min-w-72 max-md:min-w-0">
          <BadgeList values={flags(x)} label={(k) => t(k)} />
        </span>
      ),
    },
  ];
  return (
    <>
      <PageHeader title={title} subtitle={t("admin.apps.saml.subtitle")} badges={<SourceCell source="config" />} />
      <Panel title={t("admin.apps.saml.idp")}>
        <div className={formGrid}>
          <CopyField label={t("admin.saml.entity_id")} value={data.entity_id ?? ""} hint={t("admin.apps.saml.entity_hint")} />
          <CopyField label={t("admin.apps.saml.metadata_url")} value={data.metadata_url ?? ""} hint={t("admin.apps.saml.metadata_hint")} />
        </div>
        {data.metadata_url && (
          <p className="m-0">
            <a href={data.metadata_url} target="_blank" rel="noreferrer">
              {t("admin.apps.saml.open_metadata")}
            </a>
          </p>
        )}
      </Panel>
      <ListToolbar
        search={{ label: t("admin.apps.saml.search"), value: query.q ?? "", onChange: (v) => replaceHash(linkWith({ q: v.trim() ? v : undefined }, "saml")) }}
        count={rows.length}
        noun="service_providers"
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
      <AppsNote>{t("admin.apps.saml.config_note")}</AppsNote>
    </>
  );
}

function Metadata({ value }: { value: string }) {
  const { t } = useUI();
  return value === "file" || value === "config" ? <>{t(`admin.saml.metadata.${value}`)}</> : <span className="font-mono text-[0.8125rem] break-all">{value}</span>;
}

/** One service provider: where assertions go, what they say, and how they are protected. */
function ServiceProvider({ sp }: { sp: SAMLServiceProvider }) {
  const { t } = useUI();
  const f = useFormat();
  const on = (v: boolean) => (v ? <Badge tone="success">{t("admin.apps.on")}</Badge> : <Badge>{t("admin.apps.off")}</Badge>);
  return (
    <>
      <PageHeader title={sp.name || sp.entity_id} subtitle={sp.name ? <span className="font-mono text-[0.8125rem] break-all">{sp.entity_id}</span> : undefined} badges={<SourceCell source="config" />} />
      <Panel title={t("admin.apps.saml.sp")}>
        <Facts
          columns={2}
          items={[
            { label: t("admin.saml.entity_id"), value: sp.entity_id, mono: true },
            { label: t("admin.saml.metadata"), value: <Metadata value={sp.metadata} /> },
            {
              label: t("admin.col.name_id"),
              value: (
                <span className="flex flex-col">
                  <span>{f.nameId(sp.name_id_format)}</span>
                  <span className="font-mono text-xs text-muted-foreground">{sp.name_id_format}</span>
                </span>
              ),
            },
            {
              label: t("admin.col.acs"),
              value: (
                <span className="flex flex-col gap-0.5">
                  {sp.acs_urls.map((u) => (
                    <span key={u} className="font-mono text-[0.8125rem] break-all">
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
          <ul className="m-0 flex list-none flex-wrap gap-1 p-0">
            {sp.attributes.map((a) => (
              <li key={a}>
                <Badge mono>{a}</Badge>
              </li>
            ))}
          </ul>
        ) : (
          <p className="m-0 text-muted-foreground">{t("admin.none")}</p>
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
      <AppsNote>{t("admin.apps.saml.config_note")}</AppsNote>
    </>
  );
}
