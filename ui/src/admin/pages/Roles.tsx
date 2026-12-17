import { useMemo, useState } from "react";
import { useUI } from "../../App";
import type { AccessRule, RoleEntity, RoleSpec } from "../api/apps";
import { useConsole, usePage, useRoute } from "../context";
import { link } from "../route";
import {
  activeTab,
  Button,
  ButtonLink,
  ChipsField,
  CopyField,
  DataTable,
  EmptyState,
  Field,
  Icon,
  PageHeader,
  Pager,
  Panel,
  Pending,
  SectionNav,
  Tabs,
  TypedConfirmDialog,
  useAsyncAction,
  useLoad,
  useToast,
  type Column,
  type TabItem,
} from "../components";
import { accessMode, changedKeys, clean, countBySection, roleProblems, type Problems } from "./appsForm";
import { NEW } from "./Clients";
import { AccessFields, byName, EntityBadges, EntityNotes, EntityToolbar, JsonView, SaveBar, SourceCell, StatusCell, useApps, useCanEdit, useChangedBy, useEntityList, useProblemText } from "./appsShared";

// Realm roles: who has them by rule (the rule is inline in the role), and the roles each
// includes. Users assigned a role in the console have it as well.

const sections: Record<string, string[]> = { general: ["name"], members: ["rule"], includes: ["includes"] };

const ruleOf = (s: RoleSpec): AccessRule => ({ emails: s.emails, subjects: s.subjects, domains: s.domains, groups: s.groups, any_user: s.any_user });

export function Roles() {
  const { t, fmt } = useUI();
  const apps = useApps();
  const canEdit = useCanEdit();
  const { session } = useConsole();
  usePage({ title: t("admin.nav.roles"), crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.roles") }] });
  const { all, list, filters, setFilters, counts } = useEntityList("roles", apps.roles, (r: RoleEntity) => ({ id: r.name, source: r.source, problem: r.problem }));
  const rule = useRuleSummary();
  const cols: Column<RoleEntity>[] = [
    { key: "role", header: t("admin.col.role"), width: "m", cell: (r) => <span className="gh-admin-mono">{r.name}</span> },
    { key: "rule", header: t("admin.apps.role.who"), cell: (r) => rule(r.spec) },
    { key: "includes", header: t("admin.apps.role.includes"), hideOnPhone: true, cell: (r) => (r.spec.includes?.length ? <span className="gh-admin-mono">{r.spec.includes.join(", ")}</span> : "—") },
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
        title={t("admin.nav.roles")}
        subtitle={t(session.runtime_config ? "admin.apps.runtime_on" : "admin.apps.runtime_off")}
        actions={
          canEdit && (
            <ButtonLink variant="primary" href={link("roles", NEW)}>
              {t("admin.apps.role.new")}
            </ButtonLink>
          )
        }
      />
      <EntityToolbar
        label={t("admin.apps.role.search")}
        placeholder={t("admin.apps.role.search_ph")}
        filters={filters}
        setFilters={setFilters}
        counts={counts}
        total={list.ready ? list.total : undefined}
        noun={t("admin.nav.roles")}
      />
      <Panel flush>
        {!list.ready || !all.data ? (
          <Pending err={all.err} onRetry={all.reload} />
        ) : (
          <DataTable
            caption={t("admin.nav.roles")}
            columns={cols}
            rows={list.items}
            rowKey={(r) => r.name}
            rowHref={(r) => link("roles", r.name)}
            empty={
              <EmptyState
                title={filtered ? t("admin.apps.none_match") : t("admin.apps.role.none")}
                action={
                  filtered ? (
                    <Button onClick={() => setFilters({ q: "", source: "all" })}>{t("admin.list.clear_filters")}</Button>
                  ) : canEdit ? (
                    <ButtonLink href={link("roles", NEW)}>{t("admin.apps.role.new")}</ButtonLink>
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

/** A role's rule in a few words: "Everyone", "Assigned only", or the lists' sizes. */
function useRuleSummary() {
  const { t } = useUI();
  return (s: RoleSpec) => {
    switch (accessMode(s)) {
      case "any":
        return t("admin.apps.access.any");
      case "none":
        return <span className="gh-admin-muted">{t("admin.apps.role.assigned_only")}</span>;
      default:
        return [
          s.emails?.length ? t("admin.apps.rule.emails", { n: String(s.emails.length) }) : "",
          s.domains?.length ? t("admin.apps.rule.domains", { list: s.domains.join(", ") }) : "",
          s.groups?.length ? t("admin.apps.rule.groups", { list: s.groups.join(", ") }) : "",
          s.subjects?.length ? t("admin.apps.rule.subjects", { n: String(s.subjects.length) }) : "",
        ]
          .filter(Boolean)
          .join(" · ");
    }
  };
}

export function RoleEditor({ id }: { id: string }) {
  const { t } = useUI();
  const apps = useApps();
  const create = id === NEW;
  const loaded = useLoad<RoleEntity | undefined>(() => (create ? Promise.resolve(undefined) : apps.role(id)), [id]);
  const groups = useLoad(() => apps.groupNames().catch(() => [] as string[]));
  const roles = useLoad(() => apps.roles().catch(() => [] as RoleEntity[]));
  const title = create ? t("admin.apps.role.new") : id;
  usePage({ title, crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.roles"), href: link("roles") }, { label: title }] });
  if (!create && !loaded.data) {
    return (
      <>
        <PageHeader title={title} />
        <Pending err={loaded.err} onRetry={loaded.reload} />
      </>
    );
  }
  return (
    <RoleForm
      key={loaded.data?.updated_at ?? 0}
      id={id}
      entity={loaded.data}
      reload={loaded.reload}
      groups={groups.data ?? []}
      roleNames={(roles.data ?? []).map((r) => r.name).filter((n) => n !== id)}
    />
  );
}

function RoleForm({ id, entity, reload, groups, roleNames }: { id: string; entity?: RoleEntity; reload: () => Promise<void>; groups: string[]; roleNames: string[] }) {
  const { t } = useUI();
  const { tab } = useRoute();
  const apps = useApps();
  const toast = useToast();
  const text = useProblemText();
  const changedBy = useChangedBy();
  const canEdit = useCanEdit();
  const create = !entity;
  const readOnly = !canEdit || entity?.source === "config";
  const original = useMemo<RoleSpec>(() => entity?.spec ?? {}, [entity]);
  const [draft, setDraft] = useState<RoleSpec>(original);
  const [name, setName] = useState("");
  const [jsonOK, setJsonOK] = useState(true);
  const [attempted, setAttempted] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const save = useAsyncAction();
  const all = roleProblems(draft, { create, name, self: entity?.name });
  const changed = changedKeys(original, draft).concat(create && name ? ["name"] : []);
  const problems: Problems = readOnly ? {} : create && !attempted ? Object.fromEntries(Object.entries(all).filter(([k]) => k !== "name" || name !== "")) : all;
  const errorCount = Object.keys(all).length;
  const per = countBySection(problems, sections);
  const roleName = entity?.name ?? name.trim();
  const tabs: TabItem[] = [
    { id: "settings", label: t("admin.apps.tab.settings") },
    { id: "json", label: t("admin.apps.tab.json") },
  ];
  const current = activeTab(tabs, tab);
  const base = ["roles", id];

  const doSave = () => {
    setAttempted(true);
    if (!jsonOK || errorCount > 0) return;
    const spec = clean(draft);
    save.run(() => (create ? apps.createRole(roleName, spec) : apps.updateRole(roleName, spec)), {
      action: t(create ? "admin.apps.role.creating" : "admin.apps.role.saving", { name: roleName }),
      then: async () => {
        toast(t(create ? "admin.apps.role.created" : "admin.apps.saved", { name: roleName }));
        if (create) window.location.hash = link("roles", roleName);
        else await reload();
      },
    });
  };

  return (
    <>
      <PageHeader
        title={create ? t("admin.apps.role.new") : roleName}
        badges={entity && <EntityBadges source={entity.source} problem={entity.problem} dirty={!readOnly && changed.length > 0} />}
        subtitle={t("admin.apps.role.subtitle")}
        actions={
          entity &&
          !readOnly && (
            <Button variant="danger" onClick={() => setDeleting(true)}>
              {t("admin.delete")}
            </Button>
          )
        }
      />
      {entity && <EntityNotes source={entity.source} problem={entity.problem} kind="role" />}
      <Tabs label={t("admin.apps.role.tabs")} tabs={tabs} current={current} base={base} />
      {current === "json" ? (
        <Panel>
          <JsonView spec={draft} onChange={setDraft} readOnly={readOnly} onValidity={setJsonOK} />
        </Panel>
      ) : (
        <div className="gh-admin-apps-editor">
          <SectionNav
            label={t("admin.apps.role.sections")}
            sections={[
              { id: "ro-general", label: t("admin.apps.sec.general"), errors: per.general },
              { id: "ro-members", label: t("admin.apps.role.who"), errors: per.members },
              { id: "ro-includes", label: t("admin.apps.role.includes"), errors: per.includes },
            ]}
          />
          <div className="gh-admin-apps-form">
            <Panel id="ro-general" title={t("admin.apps.sec.general")}>
              {create ? (
                <Field label={t("admin.col.name")} value={name} onChange={setName} required mono hint={t("admin.apps.role.name_hint")} error={text(problems.name)} autoComplete="off" />
              ) : (
                <CopyField label={t("admin.col.name")} value={roleName} hint={t("admin.apps.role.name_fixed")} />
              )}
            </Panel>
            <Panel id="ro-members" title={t("admin.apps.role.who")}>
              <AccessFields
                legend={t("admin.apps.role.who_legend")}
                value={ruleOf(draft)}
                onChange={(a) => setDraft((d) => ({ includes: d.includes, ...(a ?? {}) }))}
                problems={problems}
                prefix="rule"
                allowNone
                noneLabel={t("admin.apps.role.assigned_only")}
                noneDescription={t("admin.apps.role.assigned_only_d")}
                groups={groups}
                disabled={readOnly}
              />
            </Panel>
            <Panel id="ro-includes" title={t("admin.apps.role.includes")}>
              <ChipsField
                label={t("admin.apps.role.includes")}
                values={draft.includes ?? []}
                onChange={(v) => setDraft((d) => ({ ...d, includes: v }))}
                suggestions={roleNames}
                placeholder={t("admin.apps.add_role")}
                hint={t("admin.apps.role.includes_hint")}
                error={text(problems.includes)}
                disabled={readOnly}
              />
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
          saveLabel={t(create ? "admin.apps.role.create" : "admin.apps.save_changes")}
          hideDiscard={create}
        />
      )}
      {entity && (
        <TypedConfirmDialog
          open={deleting}
          onClose={() => setDeleting(false)}
          title={t("admin.apps.role.delete_title", { name: entity.name })}
          body={t("admin.apps.role.delete_body")}
          consequences={[t("admin.apps.role.delete_users"), t("admin.apps.rotate_audit", { event: "role_deleted" })]}
          expected={entity.name}
          confirmLabel={t("admin.apps.role.delete")}
          success={t("admin.apps.deleted", { name: entity.name })}
          onConfirm={async () => {
            await apps.deleteRole(entity.name);
            window.location.hash = link("roles");
          }}
        />
      )}
    </>
  );
}
