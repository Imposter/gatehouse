import { useState } from "react";
import { useUI } from "../App";
import { ActionError, link, Panel, Pending, Table, useAction, useConsole, useLoad } from "./Console";
import { PageHeader } from "./components";

/** Webhooks: each endpoint, its deliveries, and sending them again. */
export function Webhooks({ id: open }: { id?: string }) {
  const { t } = useUI();
  const { api } = useConsole();
  const { data, err } = useLoad(() => api.webhooks());
  return (
    <>
      <PageHeader title={t("admin.nav.webhooks")} />
      {!data ? (
        <Pending err={err} />
      ) : (
        <Table
          head={[t("admin.col.webhook"), t("admin.col.url"), t("admin.col.events"), t("admin.col.pending"), t("admin.col.failed")]}
          rows={data.webhooks.map((w) => [
            <a href={link("webhooks", w.id)} aria-current={open === w.id ? "true" : undefined}>
              {w.id}
            </a>,
            <span className="gh-admin-mono gh-small">{w.url}</span>,
            w.events.join(", "),
            String(w.pending),
            String(w.failed),
          ])}
          empty={t("admin.webhooks.none")}
        />
      )}
      {open && <Deliveries key={open} id={open} />}
    </>
  );
}

function Deliveries({ id }: { id: string }) {
  const { t, fmt } = useUI();
  const { api, can } = useConsole();
  const [status, setStatus] = useState("");
  const { data, err, reload } = useLoad(() => api.deliveries(id, status), [status]);
  const act = useAction();
  const [sent, setSent] = useState(false);
  const operate = can("operator");
  return (
    <Panel
      title={t("admin.webhooks.deliveries", { id })}
      actions={
        operate && (
          <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => act.run(async () => (await api.testWebhook(id), setSent(true), await reload()))}>
            {t("admin.webhooks.test")}
          </button>
        )
      }
    >
      <div className="gh-admin-filter">
        <select className="gh-select" value={status} onChange={(e) => setStatus(e.target.value)} aria-label={t("admin.col.status")}>
          <option value="">{t("admin.webhooks.all")}</option>
          {["pending", "delivered", "failed"].map((s) => (
            <option key={s} value={s}>
              {t(`admin.webhooks.status.${s}`)}
            </option>
          ))}
        </select>
      </div>
      {sent && (
        <p className="gh-alert gh-alert-info" role="status">
          {t("admin.webhooks.test_sent")}
        </p>
      )}
      <ActionError err={act.err} />
      {!data ? (
        <Pending err={err} />
      ) : (
        <Table
          head={[t("admin.col.time"), t("admin.col.event"), t("admin.col.status"), t("admin.col.attempts"), t("admin.col.last_error"), ""]}
          rows={data.deliveries.map((d) => [
            fmt.dateTime(d.created_at),
            <code>{d.event_type}</code>,
            t(`admin.webhooks.status.${d.status}`),
            String(d.attempts),
            <span className="gh-small">{[d.last_status ? `HTTP ${d.last_status}` : "", d.last_error ?? ""].filter(Boolean).join(" · ")}</span>,
            operate && d.status !== "pending" ? (
              <button className="gh-button gh-button-small" disabled={act.busy} onClick={() => act.run(async () => (await api.redeliver(id, d.id), await reload()))}>
                {t("admin.webhooks.redeliver")}
              </button>
            ) : (
              ""
            ),
          ])}
          empty={t("admin.none")}
        />
      )}
    </Panel>
  );
}
