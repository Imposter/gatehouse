import { useState, type FormEvent } from "react";
import { useUI } from "../App";
import type { AuditEvent } from "./adminApi";
import { ActionError, Input, link, Panel, Pending, Table, useConsole, useLoad } from "./Console";
import { PageHeader } from "./components";

const pageSize = 50;

/** The audit log: filter by event and user, newest first, a page at a time. */
export function Audit() {
  const { t } = useUI();
  const { api } = useConsole();
  const [event, setEvent] = useState("");
  const [user, setUser] = useState("");
  const [filter, setFilter] = useState({ event: "", user: "" });
  // The pages so far: each starts before the last event of the one before it.
  const [cursors, setCursors] = useState<(number | undefined)[]>([undefined]);
  const before = cursors[cursors.length - 1];
  const { data, err } = useLoad(() => api.audit(filter.event, filter.user, before, pageSize), [filter, before]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setCursors([undefined]);
    setFilter({ event: event.trim(), user: user.trim() });
  };
  const events = data?.events;
  return (
    <>
      <PageHeader title={t("admin.nav.audit")} />
      <form className="gh-admin-filter" onSubmit={submit}>
        <Input label={t("admin.audit.event")} value={event} onChange={setEvent} placeholder="login_succeeded" />
        <Input label={t("admin.audit.user")} value={user} onChange={setUser} />
        <button className="gh-button" type="submit">
          {t("admin.filter")}
        </button>
      </form>
      {!events ? (
        <Pending err={err} />
      ) : (
        <>
          <AuditTable events={events} />
          <div className="gh-actions">
            {cursors.length > 1 && (
              <button className="gh-button gh-button-small" onClick={() => setCursors(cursors.slice(0, -1))}>
                {t("admin.newer")}
              </button>
            )}
            {events.length === pageSize && (
              <button className="gh-button gh-button-small" onClick={() => setCursors([...cursors, events[events.length - 1].id])}>
                {t("admin.older")}
              </button>
            )}
          </div>
        </>
      )}
    </>
  );
}

/** Audit events in a table, each with its details. */
export function AuditTable({ events }: { events: AuditEvent[] }) {
  const { t, fmt } = useUI();
  return (
    <Table
      head={[t("admin.col.time"), t("admin.col.event"), t("admin.col.user"), t("admin.col.client"), t("admin.col.detail")]}
      rows={events.map((e) => [
        fmt.dateTime(e.ts),
        <code>{e.event}</code>,
        e.user_id ? <a href={link("users", e.user_id)}>{e.user_id}</a> : "",
        e.client_id ?? "",
        e.detail ? <span className="gh-admin-mono gh-small">{JSON.stringify(e.detail)}</span> : "",
      ])}
    />
  );
}

/** The settings: the configuration as loaded, secrets redacted. */
export function Settings() {
  const { t } = useUI();
  const { api } = useConsole();
  const { data, err } = useLoad(() => api.settings());
  return (
    <>
      <PageHeader title={t("admin.nav.settings")} subtitle={t("admin.settings_body")} />
      {data ? (
        <Panel title={data.realm || t("admin.settings_server")}>
          <pre className="gh-admin-code">{data.yaml}</pre>
        </Panel>
      ) : err ? (
        <ActionError err={err} />
      ) : (
        <Pending err={err} />
      )}
    </>
  );
}
