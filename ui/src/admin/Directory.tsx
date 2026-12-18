import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useUI } from "../App";
import type { APIUser, Group } from "./adminApi";
import { usePeopleApi } from "./api/people";
import { useConsole, useRoute, usePage } from "./context";
import { link, linkWith } from "./route";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  ActionError,
  Button,
  ConfirmDialog,
  DataTable,
  EmptyState,
  Facts,
  Field,
  FilterChips,
  Icon,
  ListToolbar,
  localPage,
  Muted,
  PageHeader,
  Pager,
  Panel,
  Pending,
  Select,
  SidePanel,
  SourceBadge,
  Split,
  TypedConfirmDialog,
  useAsyncAction,
  useFormat,
  useList,
  useLoad,
  type Column,
} from "./components";
import { addRow, FormActions, PersonCell, replaceHash, TwoLine, usePlural, useUpstreamName, UserPicker } from "./pages/peopleParts";

type GroupFilters = { q: string; source: "" | "config" | "database" };

/** Groups: the configuration's (members by rule) and the database's, searched, and New group. */
export function Groups() {
  const { t } = useUI();
  const format = useFormat();
  const { api, can } = useConsole();
  const route = useRoute();
  usePage({ title: t("admin.nav.groups") });
  const [creating, setCreating] = useState(false);
  const [all, setAll] = useState<Group[]>([]);
  const initial = useMemo<GroupFilters>(() => ({ q: route.query.q ?? "", source: route.query.source === "config" || route.query.source === "database" ? route.query.source : "" }), []);
  const list = useList<Group, GroupFilters>({
    filters: initial,
    load: async ({ cursor, filters, limit }) => {
      const gs = (await api.groups()).groups;
      setAll(gs);
      const q = filters.q.trim().toLowerCase();
      const hits = gs.filter(
        (g) => (!filters.source || g.source === filters.source) && (!q || g.path.toLowerCase().includes(q) || g.name.toLowerCase().includes(q) || g.description.toLowerCase().includes(q)),
      );
      return localPage(hits, cursor, limit);
    },
  });
  const f = list.filters;
  useEffect(() => replaceHash(linkWith({ q: f.q.trim() || undefined, source: f.source || undefined }, "groups")), [f.q, f.source]);
  const cols: Column<Group>[] = [
    { key: "name", header: t("admin.col.name"), cell: (g) => <TwoLine main={g.name} sub={g.path !== g.name ? g.path : undefined} mono />, width: "m" },
    { key: "desc", header: t("admin.col.description"), cell: (g) => g.description, truncate: (g) => g.description, hideOnPhone: true },
    { key: "parent", header: t("admin.groups.parent"), cell: (g) => (g.parent ? <a href={link("groups", g.parent)}>{g.parent}</a> : null), nowrap: true, width: "s", hideOnPhone: true },
    { key: "source", header: t("admin.col.source"), cell: (g) => <SourceBadge source={g.source} />, width: "s" },
  ];
  const side = creating ? (
    <SidePanel id="new-group" title={t("admin.groups.create")} onClose={() => setCreating(false)}>
      <NewGroup groups={all} onClose={() => setCreating(false)} />
    </SidePanel>
  ) : undefined;
  return (
    <>
      <PageHeader
        title={t("admin.nav.groups")}
        subtitle={t("admin.people.groups_subtitle")}
        actions={
          can("admin") && (
            <Button variant="primary" aria-expanded={creating} aria-controls={creating ? "new-group" : undefined} onClick={() => setCreating((v) => !v)}>
              {t("admin.groups.create")}
            </Button>
          )
        }
      />
      <Split side={side}>
        <div className="flex min-w-0 flex-col gap-4">
          <ListToolbar search={{ label: t("admin.people.search_groups"), value: f.q, onChange: (q) => list.setFilters({ q }) }} count={list.total} noun="groups">
            <FilterChips
              label={t("admin.col.source")}
              value={f.source}
              onChange={(source) => list.setFilters({ source })}
              options={[
                { value: "", label: t("admin.people.all") },
                { value: "database", label: format.source("database") },
                { value: "config", label: format.source("config") },
              ]}
            />
          </ListToolbar>
          <Panel flush>
            {!list.ready ? (
              <Pending err={list.err} onRetry={list.reload} />
            ) : (
              <DataTable
                caption={t("admin.nav.groups")}
                columns={cols}
                rows={list.items}
                rowKey={(g) => g.name}
                rowHref={(g) => link("groups", g.name)}
                empty={
                  <EmptyState
                    title={f.q || f.source ? t("admin.people.no_groups_match") : t("admin.groups.none")}
                    action={f.q || f.source ? <Button onClick={() => list.setFilters({ q: "", source: "" })}>{t("admin.list.clear_filters")}</Button> : undefined}
                  />
                }
              />
            )}
          </Panel>
          <Pager {...list.pager} />
        </div>
      </Split>
    </>
  );
}

function NewGroup({ groups, onClose }: { groups: Group[]; onClose: () => void }) {
  const { t } = useUI();
  const { api } = useConsole();
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [parent, setParent] = useState("");
  const act = useAsyncAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(() => api.createGroup(name.trim(), desc.trim(), parent), {
      success: t("admin.people.group_created", { name: name.trim() }),
      then: (g) => {
        window.location.hash = link("groups", g.name);
      },
    });
  };
  return (
    <form className="flex flex-col gap-3.5" onSubmit={submit}>
      <Field label={t("admin.col.name")} value={name} onChange={setName} required mono hint={t("admin.people.group_name_hint")} autoFocus autoComplete="off" />
      <Field label={t("admin.col.description")} value={desc} onChange={setDesc} />
      <Select label={t("admin.groups.parent")} value={parent} onChange={setParent} options={parentOptions(groups, "", t("admin.people.top_level"))} />
      <ActionError err={act.err} />
      <FormActions>
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button type="submit" variant="primary" busy={act.busy} disabled={!name.trim()}>
          {t("admin.create")}
        </Button>
      </FormActions>
    </form>
  );
}

/** The database groups a group may move under: not itself, nor one inside it. */
function parentOptions(groups: Group[], self: string, none: string) {
  const selfPath = groups.find((g) => g.name === self)?.path;
  return [
    { value: "", label: none },
    ...groups.filter((g) => g.source === "database" && g.name !== self && !(selfPath && g.path.startsWith(selfPath + "/"))).map((g) => ({ value: g.name, label: g.path || g.name })),
  ];
}

/** One group: what it is, editing (admins), its members (operators add and remove), delete. */
export function GroupDetail({ name }: { name: string }) {
  const { t } = useUI();
  const format = useFormat();
  const plural = usePlural();
  const upstreamName = useUpstreamName();
  const { api, can } = useConsole();
  const people = usePeopleApi();
  usePage({ title: name, crumbs: [{ label: t("admin.nav.groups"), href: link("groups") }, { label: name }] });
  const { data, err, reload } = useLoad(() => api.group(name), [name]);
  const groups = useLoad(() => api.groups().then((g) => g.groups), []);
  const [desc, setDesc] = useState("");
  const [parent, setParent] = useState("");
  const [pick, setPick] = useState("");
  const [pickKey, setPickKey] = useState(0);
  const [removing, setRemoving] = useState<APIUser>();
  const [deleting, setDeleting] = useState(false);
  const save = useAsyncAction();
  const add = useAsyncAction();
  useEffect(() => {
    if (data) {
      setDesc(data.description);
      setParent(data.parent ?? "");
    }
  }, [data]);
  const members = data?.members ?? [];
  const memberIds = useMemo(() => new Set(members.map((m) => m.id)), [members]);
  if (!data) return <Pending err={err} onRetry={reload} />;
  const editable = data.source === "database";
  const children = (groups.data ?? []).filter((g) => g.parent === data.name);
  const cols: Column<APIUser>[] = [
    { key: "user", header: t("admin.col.user"), cell: (m) => <PersonCell id={m.id} name={m.name} email={m.email} />, width: "l" },
    { key: "up", header: t("admin.people.signs_in_with"), cell: (m) => upstreamName(m.upstream), nowrap: true, hideOnPhone: true },
    {
      key: "actions",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (m) =>
        editable && can("operator") ? (
          <Button small variant="danger" aria-label={t("admin.remove_named", { name: m.name || m.email || m.id })} onClick={() => setRemoving(m)}>
            {t("admin.remove")}
          </Button>
        ) : null,
    },
  ];
  return (
    <>
      <PageHeader
        title={data.name}
        badges={<SourceBadge source={data.source} />}
        subtitle={data.description || (data.path !== data.name ? data.path : undefined)}
        actions={
          editable &&
          can("admin") && (
            <Button variant="danger" onClick={() => setDeleting(true)}>
              {t("admin.groups.delete")}
            </Button>
          )
        }
      />
      {!editable && (
        <Alert role="note" className="border-border-strong bg-bg-accent">
          <Icon name="info" />
          <AlertDescription className="text-foreground">{t("admin.people.config_group")}</AlertDescription>
        </Alert>
      )}
      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
        <Panel title={t("admin.people.summary")}>
          <Facts
            items={[
              { label: t("admin.col.path"), value: data.path, mono: true },
              { label: t("admin.groups.parent"), value: data.parent ? <a href={link("groups", data.parent)}>{data.parent}</a> : t("admin.people.top_level") },
              {
                label: t("admin.people.subgroups"),
                value: children.length ? (
                  <span className="flex flex-wrap gap-x-3 gap-y-1">
                    {children.map((c) => (
                      <a key={c.name} href={link("groups", c.name)}>
                        {c.name}
                      </a>
                    ))}
                  </span>
                ) : undefined,
              },
              { label: t("admin.groups.members"), value: editable ? format.count(members.length, "members") : <Muted>{t("admin.people.by_rule")}</Muted> },
            ]}
          />
        </Panel>
        {editable && can("admin") && (
          <Panel title={t("admin.people.edit_group")} note={t("admin.people.admins_edit")}>
            <form
              className="flex flex-col gap-3.5"
              onSubmit={(e) => {
                e.preventDefault();
                save.run(() => people.updateGroup(name, { description: desc.trim(), parent }), { success: t("admin.people.group_saved"), then: () => (reload(), groups.reload()) });
              }}
            >
              <Field label={t("admin.col.description")} value={desc} onChange={setDesc} />
              <Select label={t("admin.groups.parent")} value={parent} onChange={setParent} options={parentOptions(groups.data ?? [], name, t("admin.people.top_level"))} />
              <ActionError err={save.err} />
              <FormActions>
                <Button type="submit" variant="primary" busy={save.busy} disabled={desc.trim() === data.description && parent === (data.parent ?? "")}>
                  {t("admin.save")}
                </Button>
              </FormActions>
            </form>
          </Panel>
        )}
      </div>
      {editable && (
        <Panel title={t("admin.groups.members")} flush note={format.count(members.length, "members")}>
          {can("operator") && (
            <form
              className={addRow}
              aria-label={t("admin.groups.add_member")}
              onSubmit={(e) => {
                e.preventDefault();
                if (pick)
                  add.run(() => api.addMember(name, pick), {
                    success: t("admin.people.member_added"),
                    then: async () => {
                      setPick("");
                      setPickKey((k) => k + 1);
                      await reload();
                    },
                  });
              }}
            >
              <div className="min-w-0 flex-[1_1_18rem]">
                <UserPicker key={pickKey} label={t("admin.people.add_member")} onPick={setPick} exclude={memberIds} />
              </div>
              <Button type="submit" disabled={!pick} busy={add.busy}>
                {t("admin.add")}
              </Button>
              {add.err ? (
                <div className="basis-full">
                  <ActionError err={add.err} />
                </div>
              ) : null}
            </form>
          )}
          <DataTable
            caption={t("admin.groups.members")}
            columns={cols}
            rows={members}
            rowKey={(m) => m.id}
            rowHref={(m) => link("users", m.id)}
            empty={
              <div className="p-4">
                <EmptyState title={t("admin.people.no_members")} />
              </div>
            }
          />
        </Panel>
      )}
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(undefined)}
        title={t("admin.people.remove_member_title", { name: removing?.name || removing?.email || removing?.id || "", group: data.name })}
        body={t("admin.people.remove_member_body")}
        confirmLabel={t("admin.remove")}
        success={t("admin.people.member_removed")}
        onConfirm={async () => {
          await api.removeMember(name, removing!.id);
          await reload();
        }}
      />
      <TypedConfirmDialog
        open={deleting}
        onClose={() => setDeleting(false)}
        title={t("admin.people.delete_group_title", { name: data.name })}
        body={t("admin.people.delete_group_body")}
        consequences={[plural("admin.people.delete_group_members", members.length), ...(children.length ? [t("admin.people.delete_group_children")] : [])]}
        expected={data.name}
        confirmLabel={t("admin.groups.delete")}
        success={t("admin.people.group_deleted", { name: data.name })}
        onConfirm={async () => {
          await api.deleteGroup(name);
          window.location.hash = link("groups");
        }}
      />
    </>
  );
}
