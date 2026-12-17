import { useMemo, useState } from "react";
import { useUI } from "../../App";
import type { ResourceEntity, ResourceSpec } from "../api/apps";
import { useConsole, usePage, useRoute } from "../context";
import { link } from "../route";
import {
  activeTab,
  Badge,
  Button,
  ButtonLink,
  ChipsField,
  ConfirmDialog,
  CopyField,
  DataTable,
  EmptyState,
  Field,
  Icon,
  PageHeader,
  Pager,
  Panel,
  Pending,
  SecretDialog,
  SectionNav,
  Tabs,
  Toggle,
  TypedConfirmDialog,
  useAsyncAction,
  useLoad,
  useToast,
  type Column,
  type TabItem,
} from "../components";
import { changedKeys, clean, countBySection, resourceProblems, type Problems } from "./appsForm";
import { NEW } from "./Clients";
import { AccessFields, byName, EntityBadges, EntityNotes, EntityToolbar, JsonView, SaveBar, SourceCell, StatusCell, useApps, useCanEdit, useChangedBy, useEntityList, useProblemText } from "./appsShared";

// Resources (protected APIs): a list, and one resource's typed form with its JSON in the
// Advanced tab, as for clients. A resource is named by its URL (the access token's aud).

const sections: Record<string, string[]> = {
  general: ["url", "name", "theme"],
  tokens: ["scopes", "signing_alg", "require_acr"],
  introspection: ["introspection"],
  access: ["access"],
};

export function Resources() {
  const { t, fmt } = useUI();
  const apps = useApps();
  const canEdit = useCanEdit();
  const { session } = useConsole();
  usePage({ title: t("admin.nav.resources"), crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.resources") }] });
  const { all, list, filters, setFilters, counts } = useEntityList("resources", apps.resources, (r: ResourceEntity) => ({ id: r.name, name: r.spec.name, source: r.source, problem: r.problem }));
  const cols: Column<ResourceEntity>[] = [
    {
      key: "resource",
      header: t("admin.col.resource"),
      width: "l",
      cell: (r) => (
        <span className="gh-admin-apps-name">
          <span>{r.spec.name || r.name}</span>
          <span className="gh-admin-mono">{r.name}</span>
        </span>
      ),
    },
    {
      key: "scopes",
      header: t("admin.col.scopes"),
      hideOnPhone: true,
      cell: (r) => (
        <span className="gh-admin-apps-grants">
          {(r.spec.scopes ?? []).map((s) => (
            <Badge key={s}>{s}</Badge>
          ))}
        </span>
      ),
    },
    { key: "introspection", header: t("admin.apps.resource.introspection"), width: "s", hideOnPhone: true, cell: (r) => (r.spec.introspection ? t("admin.apps.on") : t("admin.apps.off")) },
    { key: "source", header: t("admin.col.source"), width: "s", cell: (r) => <SourceCell source={r.source} /> },
    {
      key: "updated",
      header: t("admin.col.updated"),
      hideOnPhone: true,
      cell: (r) =>
        r.updated_at || r.created_at ? (
          <span>
            {fmt.date(r.updated_at || r.created_at || 0)} <span className="gh-admin-apps-by">· {byName(r.updated_by || r.created_by)}</span>
          </span>
        ) : (
          <span className="gh-admin-apps-by">—</span>
        ),
    },
    { key: "status", header: t("admin.col.status"), width: "s", cell: (r) => <StatusCell problem={r.problem} /> },
  ];
  const filtered = filters.q !== "" || filters.source !== "all";
  return (
    <>
      <PageHeader
        title={t("admin.nav.resources")}
        subtitle={t(session.runtime_config ? "admin.apps.runtime_on" : "admin.apps.runtime_off")}
        actions={
          canEdit && (
            <ButtonLink variant="primary" href={link("resources", NEW)}>
              {t("admin.apps.resource.new")}
            </ButtonLink>
          )
        }
      />
      <EntityToolbar
        label={t("admin.apps.resource.search")}
        placeholder={t("admin.apps.resource.search_ph")}
        filters={filters}
        setFilters={setFilters}
        counts={counts}
        total={list.ready ? list.total : undefined}
        noun={t("admin.nav.resources")}
      />
      <Panel flush>
        {!list.ready || !all.data ? (
          <Pending err={all.err} onRetry={all.reload} />
        ) : (
          <DataTable
            caption={t("admin.nav.resources")}
            columns={cols}
            rows={list.items}
            rowKey={(r) => r.name}
            rowHref={(r) => link("resources", r.name)}
            empty={
              <EmptyState
                title={filtered ? t("admin.apps.none_match") : t("admin.apps.resource.none")}
                action={
                  filtered ? (
                    <Button onClick={() => setFilters({ q: "", source: "all" })}>{t("admin.list.clear_filters")}</Button>
                  ) : canEdit ? (
                    <ButtonLink href={link("resources", NEW)}>{t("admin.apps.resource.new")}</ButtonLink>
                  ) : undefined
                }
              />
            }
          />
        )}
      </Panel>
      <Pager {...list.pager} />
      {counts.config > 0 && (
        <p className="gh-admin-apps-note">
          <Icon name="lock" size={16} />
          <span>{t("admin.apps.config_list_note")}</span>
        </p>
      )}
    </>
  );
}

const fieldOf = (k: string) => k.split(".")[0];

export function ResourceEditor({ id }: { id: string }) {
  const { t } = useUI();
  const apps = useApps();
  const create = id === NEW;
  const loaded = useLoad<ResourceEntity | undefined>(() => (create ? Promise.resolve(undefined) : apps.resource(id)), [id]);
  const groups = useLoad(() => apps.groupNames().catch(() => [] as string[]));
  const title = create ? t("admin.apps.resource.new") : loaded.data?.spec.name || id;
  usePage({ title, crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.resources"), href: link("resources") }, { label: title }] });
  if (!create && !loaded.data) {
    return (
      <>
        <PageHeader title={title} />
        <Pending err={loaded.err} onRetry={loaded.reload} />
      </>
    );
  }
  return <ResourceForm key={loaded.data?.updated_at ?? 0} id={id} entity={loaded.data} reload={loaded.reload} groups={groups.data ?? []} />;
}

function ResourceForm({ id, entity, reload, groups }: { id: string; entity?: ResourceEntity; reload: () => Promise<void>; groups: string[] }) {
  const { t } = useUI();
  const { tab } = useRoute();
  const apps = useApps();
  const toast = useToast();
  const text = useProblemText();
  const changedBy = useChangedBy();
  const canEdit = useCanEdit();
  const create = !entity;
  const readOnly = !canEdit || entity?.source === "config";
  const original = useMemo<ResourceSpec>(() => entity?.spec ?? { url: "", name: "", access: { any_user: true } }, [entity]);
  const [draft, setDraft] = useState<ResourceSpec>(original);
  const [jsonOK, setJsonOK] = useState(true);
  const [attempted, setAttempted] = useState(false);
  const [secret, setSecret] = useState<{ value: string; title: string; body: string; then?: () => void }>();
  const [rotating, setRotating] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const save = useAsyncAction();
  const all = resourceProblems(draft, { create });
  const changed = changedKeys(original, draft);
  const problems: Problems = readOnly ? {} : create && !attempted ? Object.fromEntries(Object.entries(all).filter(([k]) => changed.includes(fieldOf(k)))) : all;
  const errorCount = Object.keys(all).length;
  const per = countBySection(problems, sections);
  const set = (p: Partial<ResourceSpec>) => setDraft((d) => ({ ...d, ...p }));
  const url = entity?.name ?? draft.url ?? "";
  const name = draft.name || url;
  const tabs: TabItem[] = [
    { id: "settings", label: t("admin.apps.tab.settings") },
    { id: "json", label: t("admin.apps.tab.json") },
  ];
  const current = activeTab(tabs, tab);
  const base = ["resources", id];

  const doSave = () => {
    setAttempted(true);
    if (!jsonOK || errorCount > 0) return;
    const spec = clean(draft);
    save.run(() => (create ? apps.createResource(spec) : apps.updateResource(url, spec)), {
      action: t(create ? "admin.apps.resource.creating" : "admin.apps.resource.saving", { name: spec.url ?? url }),
      then: async (r) => {
        const target = r.entity.name;
        const after = create ? () => (window.location.hash = link("resources", target)) : () => reload();
        toast(t(create ? "admin.apps.resource.created" : "admin.apps.saved", { name: target }));
        if (r.secret) setSecret({ value: r.secret, title: t("admin.apps.resource.secret_title", { name: target }), body: t("admin.apps.resource.secret_new"), then: after });
        else await after();
      },
    });
  };

  return (
    <>
      <PageHeader
        title={create ? t("admin.apps.resource.new") : name}
        badges={entity && <EntityBadges source={entity.source} problem={entity.problem} dirty={!readOnly && changed.length > 0} />}
        subtitle={entity && <span className="gh-admin-mono">{entity.name}</span>}
        actions={
          entity &&
          !readOnly && (
            <>
              {entity.has_secret && (
                <Button icon="key" onClick={() => setRotating(true)}>
                  {t("admin.apps.rotate")}
                </Button>
              )}
              <Button variant="danger" onClick={() => setDeleting(true)}>
                {t("admin.delete")}
              </Button>
            </>
          )
        }
      />
      {entity && <EntityNotes source={entity.source} problem={entity.problem} kind="resource" />}
      <Tabs label={t("admin.apps.resource.tabs")} tabs={tabs} current={current} base={base} />
      {current === "json" ? (
        <Panel>
          <JsonView spec={draft} onChange={setDraft} readOnly={readOnly} onValidity={setJsonOK} />
        </Panel>
      ) : (
        <div className="gh-admin-apps-editor">
          <SectionNav
            label={t("admin.apps.resource.sections")}
            sections={[
              { id: "rs-general", label: t("admin.apps.sec.general"), errors: per.general },
              { id: "rs-tokens", label: t("admin.apps.sec.tokens"), errors: per.tokens },
              { id: "rs-introspection", label: t("admin.apps.resource.introspection"), errors: per.introspection },
              { id: "rs-access", label: t("admin.apps.sec.access"), errors: per.access },
            ]}
          />
          <div className="gh-admin-apps-form">
            <Panel id="rs-general" title={t("admin.apps.sec.general")}>
              <div className="gh-admin-apps-grid">
                {create ? (
                  <Field
                    label={t("admin.col.url")}
                    value={draft.url ?? ""}
                    onChange={(v) => set({ url: v })}
                    type="url"
                    required
                    mono
                    placeholder="https://api.example.com"
                    hint={t("admin.apps.resource.url_hint")}
                    error={text(problems.url)}
                  />
                ) : (
                  <CopyField label={t("admin.col.url")} value={url} hint={t("admin.apps.resource.url_fixed")} />
                )}
                <Field label={t("admin.col.name")} value={draft.name ?? ""} onChange={(v) => set({ name: v })} hint={t("admin.apps.resource.name_hint")} readOnly={readOnly} />
                <Field label={t("admin.apps.theme")} value={draft.theme ?? ""} onChange={(v) => set({ theme: v })} hint={t("admin.apps.theme_hint")} readOnly={readOnly} mono />
              </div>
            </Panel>
            <Panel id="rs-tokens" title={t("admin.apps.sec.tokens")}>
              <ChipsField label={t("admin.col.scopes")} values={draft.scopes ?? []} onChange={(v) => set({ scopes: v })} placeholder={t("admin.apps.add_scope")} hint={t("admin.apps.resource.scopes_hint")} disabled={readOnly} />
              <div className="gh-admin-apps-grid">
                <Field label={t("admin.apps.signing_alg")} value={draft.signing_alg ?? ""} onChange={(v) => set({ signing_alg: v })} mono placeholder={t("admin.apps.realm_default")} hint={t("admin.apps.signing_alg_hint")} readOnly={readOnly} />
                <Field label={t("admin.apps.require_acr")} value={draft.require_acr ?? ""} onChange={(v) => set({ require_acr: v })} mono placeholder={t("admin.apps.no_requirement")} hint={t("admin.apps.require_acr_hint")} readOnly={readOnly} />
              </div>
            </Panel>
            <Panel id="rs-introspection" title={t("admin.apps.resource.introspection")}>
              <Toggle
                label={t("admin.apps.resource.introspection_on")}
                description={t("admin.apps.resource.introspection_d")}
                checked={!!draft.introspection}
                onChange={(v) => set({ introspection: v ? { client_id: draft.introspection?.client_id ?? "" } : undefined })}
                disabled={readOnly}
              />
              {draft.introspection && (
                <>
                  <Field
                    label={t("admin.apps.resource.introspection_id")}
                    value={draft.introspection.client_id ?? ""}
                    onChange={(v) => set({ introspection: { ...draft.introspection, client_id: v } })}
                    mono
                    required
                    hint={t("admin.apps.resource.introspection_id_hint")}
                    error={text(problems["introspection.client_id"])}
                    readOnly={readOnly}
                  />
                  {!readOnly && !entity?.has_secret && <p className="gh-admin-hint">{t("admin.apps.resource.secret_on_save")}</p>}
                </>
              )}
            </Panel>
            <Panel id="rs-access" title={t("admin.apps.sec.access")}>
              <AccessFields legend={t("admin.apps.resource.who")} value={draft.access} onChange={(access) => set({ access })} problems={problems} groups={groups} disabled={readOnly} />
              <p className="gh-admin-hint">
                {t("admin.apps.resource.json_only")} <a href={link(...base, "json")}>{t("admin.apps.tab.json")}</a>
              </p>
            </Panel>
          </div>
        </div>
      )}
      {!readOnly && (
        <SaveBar
          changed={changed.length}
          errors={errorCount + (jsonOK ? 0 : 1)}
          changedBy={entity ? changedBy(entity) : undefined}
          onDiscard={() => {
            setDraft(original);
            setAttempted(false);
            save.clear();
          }}
          onSave={doSave}
          busy={save.busy}
          err={save.err}
          saveLabel={t(create ? "admin.apps.resource.create" : "admin.apps.save_changes")}
          hideDiscard={create}
        />
      )}
      {entity && (
        <>
          <ConfirmDialog
            open={rotating}
            onClose={() => setRotating(false)}
            title={t("admin.apps.rotate_title", { name: entity.name })}
            body={t("admin.apps.resource.rotate_body")}
            consequences={[t("admin.apps.rotate_old"), t("admin.apps.rotate_audit", { event: "resource_secret_rotated" })]}
            confirmLabel={t("admin.apps.rotate")}
            onConfirm={async () => {
              const r = await apps.rotateResourceSecret(entity.name);
              if (r.secret) setSecret({ value: r.secret, title: t("admin.apps.resource.secret_title", { name: entity.name }), body: t("admin.apps.rotate_old") });
              await reload();
            }}
          />
          <TypedConfirmDialog
            open={deleting}
            onClose={() => setDeleting(false)}
            title={t("admin.apps.resource.delete_title", { name: name })}
            body={t("admin.apps.resource.delete_body")}
            consequences={[t("admin.apps.resource.delete_clients"), t("admin.apps.rotate_audit", { event: "resource_deleted" })]}
            expected={entity.name}
            confirmLabel={t("admin.apps.resource.delete")}
            success={t("admin.apps.deleted", { name })}
            onConfirm={async () => {
              await apps.deleteResource(entity.name);
              window.location.hash = link("resources");
            }}
          />
        </>
      )}
      <SecretDialog
        open={!!secret}
        onClose={() => {
          const then = secret?.then;
          setSecret(undefined);
          then?.();
        }}
        title={secret?.title ?? ""}
        body={secret?.body}
        secret={secret?.value ?? ""}
      />
    </>
  );
}
