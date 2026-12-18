import { useMemo, useState } from "react";
import { useUI } from "../../App";
import type { AccessRule, RoleEntity, RoleSpec } from "../api/apps";
import { usePage, useRoute } from "../context";
import { link } from "../route";
import {
  activeTab,
  BadgeList,
  Button,
  ButtonLink,
  ChipsField,
  CopyField,
  DataTable,
  EmptyState,
  Field,
  Muted,
  PageHeader,
  Pager,
  Panel,
  Pending,
  Tabs,
  TypedConfirmDialog,
  useAsyncAction,
  useFormat,
  useLoad,
  useToast,
  WhenCell,
  type Column,
  type TabItem,
} from "../components";
import { accessMode, changedKeys, clean, countBySection, ROLE_SECTIONS, roleProblems, type Problems } from "./appsForm";
import { NEW } from "./Clients";
import {
  AccessFields,
  AppsNote,
  byName,
  EditorLayout,
  EntityBadges,
  EntityNotes,
  EntityToolbar,
  JsonView,
  PillRow,
  SaveBar,
  SourceCell,
  StatusCell,
  useApps,
  useCanEdit,
  useEditableSource,
  useFileWrites,
  useChangedBy,
  useEntityList,
  useProblemSummary,
  useProblemText,
  useWhereChangesGo,
} from "./appsShared";

// Realm roles: who has them by rule (the rule is inline in the role), and the roles each
// includes. Users assigned a role in the console have it as well.

const ruleOf = (s: RoleSpec): AccessRule => ({ emails: s.emails, subjects: s.subjects, domains: s.domains, groups: s.groups, any_user: s.any_user });

export function Roles() {
  const { t } = useUI();
  const apps = useApps();
  const canEdit = useCanEdit();
  const summary = useProblemSummary();
  const whereChangesGo = useWhereChangesGo();
  const fileWrites = useFileWrites();
  usePage({ title: t("admin.nav.roles"), crumbs: [{ label: t("admin.nav.group.applications") }, { label: t("admin.nav.roles") }] });
  const { all, list, filters, setFilters, counts } = useEntityList("roles", apps.roles, (r: RoleEntity) => ({ id: r.name, source: r.source, problem: r.problem }));
  const rule = useRuleSummary();
  const cols: Column<RoleEntity>[] = [
    { key: "role", header: t("admin.col.role"), nowrap: true, cell: (r) => <span className="font-mono text-[0.8125rem]">{r.name}</span> },
    { key: "rule", header: t("admin.apps.role.who"), cell: (r) => rule(r.spec) },
    {
      key: "includes",
      header: t("admin.apps.role.includes"),
      hideOnPhone: true,
      cell: (r) => (
        <PillRow>
          <BadgeList values={r.spec.includes ?? []} mono />
        </PillRow>
      ),
    },
    { key: "source", header: t("admin.col.source"), nowrap: true, cell: (r) => <SourceCell source={r.source} /> },
    {
      key: "updated",
      header: t("admin.col.updated"),
      hideOnPhone: true,
      cell: (r) => <WhenCell unix={r.updated_at || r.created_at} by={byName(r.updated_by || r.created_by) || undefined} />,
    },
    {
      key: "status",
      header: t("admin.col.status"),
      cell: (r) => <StatusCell problem={r.problem} summary={r.problem ? summary(r.problem, roleProblems(r.spec, { self: r.name }), ROLE_SECTIONS) : undefined} />,
    },
  ];
  const filtered = filters.q !== "" || filters.source !== "all";
  return (
    <>
      <PageHeader
        title={t("admin.nav.roles")}
        subtitle={t(whereChangesGo)}
        actions={
          canEdit && (
            <ButtonLink variant="primary" icon="plus" href={link("roles", NEW)}>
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
        noun="roles"
      />
      <Panel flush>
        {!list.ready || !all.data ? (
          <div className="px-4">
            <Pending err={all.err} onRetry={all.reload} />
          </div>
        ) : (
          <DataTable
            caption={t("admin.nav.roles")}
            columns={cols}
            rows={list.items}
            rowKey={(r) => r.name}
            rowHref={(r) => link("roles", r.name)}
            empty={
              <div className="p-4">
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
              </div>
            }
          />
        )}
      </Panel>
      <Pager {...list.pager} />
      {counts.config > 0 && !fileWrites && <AppsNote>{t("admin.apps.config_list_note")}</AppsNote>}
    </>
  );
}

/** A role's rule in a few words: "Everyone", "Assigned only", or what the lists hold ("Emails: 2 · Groups: eng"). */
function useRuleSummary() {
  const { t } = useUI();
  const f = useFormat();
  // Names past the third become "+N", with all of them in the title.
  const names = (list: string[]) => (list.length > 3 ? `${list.slice(0, 3).join(", ")} +${f.number(list.length - 3)}` : list.join(", "));
  return (s: RoleSpec) => {
    switch (accessMode(s)) {
      case "any":
        return t("admin.apps.access.any");
      case "none":
        return <Muted>{t("admin.apps.role.assigned_only")}</Muted>;
      default: {
        const parts = [
          s.emails?.length ? t("admin.apps.rule.emails", { n: f.number(s.emails.length) }) : "",
          s.domains?.length ? t("admin.apps.rule.domains", { list: names(s.domains) }) : "",
          s.groups?.length ? t("admin.apps.rule.groups", { list: names(s.groups) }) : "",
          s.subjects?.length ? t("admin.apps.rule.subjects", { n: f.number(s.subjects.length) }) : "",
        ].filter(Boolean);
        const full = [s.emails?.join(", "), s.domains?.join(", "), s.groups?.join(", ")].filter(Boolean).join(" · ");
        return (
          <span className="flex flex-wrap gap-x-2 gap-y-0.5 max-md:justify-end" title={full || undefined}>
            {parts.map((p, i) => (
              <span key={i} className="whitespace-nowrap">
                {p}
                {i < parts.length - 1 && <span className="ms-2 text-muted-foreground">·</span>}
              </span>
            ))}
          </span>
        );
      }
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
  const summary = useProblemSummary();
  const { tab } = useRoute();
  const apps = useApps();
  const toast = useToast();
  const text = useProblemText();
  const changedBy = useChangedBy();
  const canEdit = useCanEdit();
  const create = !entity;
  const editableSource = useEditableSource();
  const readOnly = !canEdit || (entity !== undefined && !editableSource(entity.source));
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
  const per = countBySection(problems, ROLE_SECTIONS);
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
      {entity && (
        <EntityNotes
          source={entity.source}
          problem={entity.problem}
          summary={entity.problem ? summary(entity.problem, roleProblems(entity.spec, { self: entity.name }), ROLE_SECTIONS) : undefined}
          kind="role"
        />
      )}
      <Tabs label={t("admin.apps.role.tabs")} tabs={tabs} current={current} base={base} />
      {current === "json" ? (
        <Panel>
          <JsonView spec={draft} onChange={setDraft} readOnly={readOnly} onValidity={setJsonOK} />
        </Panel>
      ) : (
        <EditorLayout
          label={t("admin.apps.role.sections")}
          sections={[
            { id: "ro-general", label: t("admin.apps.sec.general"), errors: per.general },
            { id: "ro-members", label: t("admin.apps.role.who"), errors: per.members },
            { id: "ro-includes", label: t("admin.apps.role.includes"), errors: per.includes },
          ]}
        >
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
        </EditorLayout>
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
