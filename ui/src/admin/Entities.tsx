import { useState } from "react";
import { useUI } from "../App";
import type { Entity, EntityChange, EntityKind } from "./adminApi";
import { ActionError, Input, Panel, Pending, SourceBadge, Table, useAction, useConsole, useLoad } from "./Console";
import { PageHeader } from "./components";

// Clients, resources and roles. The configuration file's are read-only here; the
// database's (when admin.runtime_config is on) are defined as JSON in the configuration
// file's shape, checked as the file is, and in use on every instance within seconds.

const templates: Record<EntityKind, unknown> = {
  client: { client_id: "my-app", name: "My app", redirect_uris: ["https://app.example.com/callback"], access: { any_user: true } },
  resource: { url: "https://api.example.com", name: "Example API", access: { any_user: true } },
  role: { emails: ["someone@example.com"], includes: [] },
};

const nav: Record<EntityKind, string> = { client: "admin.nav.clients", resource: "admin.nav.resources", role: "admin.nav.roles" };

const pretty = (v: unknown) => JSON.stringify(v, null, 2);

export function Entities({ kind }: { kind: EntityKind }) {
  const { t, fmt } = useUI();
  const { api, can, session } = useConsole();
  const list = useLoad(() =>
    // A client's entity name is its display name in the list; its ID is client_id.
    kind === "client" ? api.clients().then((r) => r.clients.map((c) => ({ ...c, name: c.client_id }))) : kind === "resource" ? api.resources().then((r) => r.resources) : api.roles().then((r) => r.roles),
  );
  const [open, setOpen] = useState<string>(); // an entity's name, or "" for a new one
  const [secret, setSecret] = useState<EntityChange>();
  const editable = can("admin") && session.runtime_config;
  const done = async (c?: EntityChange) => {
    if (c?.secret) setSecret(c);
    setOpen(undefined);
    await list.reload();
  };
  const ents = list.data;
  return (
    <>
      <PageHeader title={t(nav[kind])} subtitle={t(session.runtime_config ? "admin.entities.body" : "admin.entities.body_off")} />
      {secret?.secret && (
        <div className="gh-alert gh-alert-info" role="status">
          <p>{t("admin.entities.secret_once", { name: secret.entity.name })}</p>
          <p>
            <code className="gh-secret gh-admin-mono">{secret.secret}</code>
          </p>
          <button className="gh-button gh-button-small" onClick={() => setSecret(undefined)}>
            {t("admin.entities.secret_saved")}
          </button>
        </div>
      )}
      {!ents ? (
        <Pending err={list.err} />
      ) : (
        <Table
          head={[t("admin.col.name"), t("admin.col.source"), t("admin.col.updated"), ""]}
          rows={ents.map((en) => [
            <button className="gh-link" onClick={() => setOpen(open === en.name ? undefined : en.name)} aria-expanded={open === en.name}>
              {en.name}
            </button>,
            <>
              <SourceBadge source={en.source} /> {en.problem && <span className="gh-badge gh-badge-danger">{t("admin.entities.not_in_use")}</span>}
            </>,
            en.updated_at ? `${fmt.dateTime(en.updated_at)}${en.updated_by ? ` · ${en.updated_by}` : ""}` : "",
            en.has_secret ? t("admin.entities.has_secret") : "",
          ])}
          empty={t("admin.none")}
        />
      )}
      {open !== undefined && open !== "" && ents?.find((x) => x.name === open) && (
        <Editor key={open} kind={kind} entity={ents.find((x) => x.name === open)} editable={editable} onDone={done} />
      )}
      {editable &&
        (open === "" ? (
          <Editor key="new" kind={kind} editable onDone={done} />
        ) : (
          <p>
            <button className="gh-button gh-button-primary" onClick={() => setOpen("")}>
              {t("admin.entities.new")}
            </button>
          </p>
        ))}
    </>
  );
}

/** One entity's definition: shown, and for the database's, changed, given a new secret or deleted. */
function Editor({ kind, entity, editable, onDone }: { kind: EntityKind; entity?: Entity; editable: boolean; onDone: (c?: EntityChange) => Promise<void> }) {
  const { t } = useUI();
  const { api } = useConsole();
  const [text, setText] = useState(pretty(entity ? entity.spec : templates[kind]));
  const [name, setName] = useState("");
  const [bad, setBad] = useState(false);
  const act = useAction();
  const mine = !entity || entity.source === "database";
  const canEdit = editable && mine;
  const save = () => {
    let spec: unknown;
    try {
      spec = JSON.parse(text);
    } catch {
      setBad(true);
      return;
    }
    setBad(false);
    act.run(async () =>
      onDone(entity ? await api.updateEntity(kind, entity.name, spec) : await api.createEntity(kind, spec, kind === "role" ? name.trim() : undefined)),
    );
  };
  return (
    <Panel title={entity ? entity.name : t("admin.entities.new")}>
      {entity && !mine && <p className="gh-alert gh-alert-info">{t("admin.config_read_only")}</p>}
      {entity?.problem && (
        <div className="gh-alert gh-alert-error" role="alert">
          <p>{t("admin.entities.problem")}</p>
          <p className="gh-small gh-admin-mono">{entity.problem}</p>
        </div>
      )}
      {!entity && kind === "role" && <Input label={t("admin.col.name")} value={name} onChange={setName} required />}
      <textarea
        className="gh-input gh-admin-code"
        rows={14}
        value={text}
        readOnly={!canEdit}
        spellCheck={false}
        onChange={(e) => setText(e.target.value)}
        aria-label={t("admin.entities.definition")}
      />
      {bad && (
        <p className="gh-alert gh-alert-error" role="alert">
          {t("admin.invalid_json")}
        </p>
      )}
      <ActionError err={act.err} />
      {canEdit && (
        <div className="gh-actions">
          {entity && (
            <button className="gh-button gh-button-danger gh-push" disabled={act.busy} onClick={() => act.run(async () => (await api.deleteEntity(kind, entity.name), await onDone()))}>
              {t("admin.delete")}
            </button>
          )}
          {entity && kind !== "role" && entity.has_secret && (
            <button className="gh-button" disabled={act.busy} onClick={() => act.run(async () => onDone(await api.rotateSecret(kind, entity.name)))}>
              {t("admin.entities.rotate")}
            </button>
          )}
          <button className="gh-button gh-button-primary" disabled={act.busy || (!entity && kind === "role" && !name.trim())} onClick={save}>
            {t(entity ? "admin.save" : "admin.create")}
          </button>
        </div>
      )}
    </Panel>
  );
}
