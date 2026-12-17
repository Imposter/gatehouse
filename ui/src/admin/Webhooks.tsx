import { useEffect } from "react";
import { useUI } from "../App";
import { useOps, type Delivery, type Webhook } from "./api/ops";
import { useConsole, useRoute, usePage } from "./context";
import { ActionError, Badge, Button, DataTable, EmptyState, Facts, FilterChips, localPage, PageHeader, Pager, Panel, Pending, SidePanel, Split, useAsyncAction, useList, useLoad, type Column, type Tone } from "./components";
import { link, linkWith } from "./route";
import { useWhen } from "./pages/opsParts";

type StatusFilter = "all" | "pending" | "failed" | "delivered";
const statuses: StatusFilter[] = ["all", "pending", "failed", "delivered"];
const statusTone: Record<Delivery["status"], Tone> = { pending: "warning", failed: "danger", delivered: "success" };

/**
 * Webhooks: a card per endpoint, and the chosen one's deliveries (#/webhooks/<id>?status=failed),
 * with one delivery's request and response in a side panel (&d=<delivery ID>).
 */
export function Webhooks({ id: open }: { id?: string }) {
  const { t } = useUI();
  const ops = useOps();
  const { session } = useConsole();
  usePage({ title: open ? open : t("admin.nav.webhooks"), crumbs: open ? [{ label: t("admin.nav.webhooks"), href: link("webhooks") }, { label: open }] : undefined });
  const { data, err, reload } = useLoad(() => ops.webhooks());
  const hooks = data?.webhooks;
  const current = hooks?.find((w) => w.id === open);
  return (
    <>
      <PageHeader
        title={t("admin.nav.webhooks")}
        subtitle={session.realm ? t("admin.ops.wh.subtitle", { realm: session.realm }) : t("admin.ops.wh.subtitle_plain")}
      />
      {!hooks ? (
        <Pending err={err} onRetry={reload} />
      ) : hooks.length === 0 ? (
        <EmptyState title={t("admin.webhooks.none")} body={t("admin.ops.wh.none_body")} />
      ) : (
        <section className="gh-admin-ops-cards" aria-label={t("admin.nav.webhooks")}>
          {hooks.map((w) => (
            <WebhookCard key={w.id} hook={w} current={w.id === open} onChanged={reload} />
          ))}
        </section>
      )}
      {open && hooks && !current && <EmptyState title={t("admin.ops.wh.unknown", { id: open })} action={<a href={link("webhooks")}>{t("admin.nav.webhooks")}</a>} />}
      {current && <Deliveries key={current.id} hook={current} onChanged={reload} />}
    </>
  );
}

function healthOf(w: Webhook): { tone: Tone; label: string } {
  if (w.failed > 0) return { tone: "danger", label: "admin.ops.wh.failing" };
  if (w.pending > 0) return { tone: "warning", label: "admin.ops.wh.retrying" };
  return { tone: "success", label: "admin.ops.wh.healthy" };
}

/** One endpoint: health, URL, events, and Send test (operator). */
function WebhookCard({ hook: w, current, onChanged }: { hook: Webhook; current: boolean; onChanged: () => unknown }) {
  const { t, locale } = useUI();
  const { can } = useConsole();
  const ops = useOps();
  const act = useAsyncAction();
  const n = (x: number) => new Intl.NumberFormat(locale).format(x);
  const health = healthOf(w);
  const hid = `wh-${w.id}`;
  const all = w.events.includes("*");
  return (
    <article className="gh-admin-ops-card" aria-labelledby={hid} aria-current={current ? "true" : undefined}>
      <div className="gh-admin-ops-card-head">
        <h2 id={hid}>{w.id}</h2>
        <Badge tone={health.tone}>{t(health.label)}</Badge>
        {w.failed > 0 && <Badge tone="danger">{t("admin.ops.wh.failed_n", { n: n(w.failed) })}</Badge>}
        {w.include_pii && <Badge tone="info">{t("admin.ops.wh.pii")}</Badge>}
        <span className="gh-admin-grow" />
        {can("operator") && (
          <Button
            small
            busy={act.busy}
            onClick={() =>
              act.run(() => ops.testWebhook(w.id), {
                success: t("admin.ops.wh.test_sent", { id: w.id }),
                toast: { href: link("webhooks", w.id), linkLabel: t("admin.ops.dash.see_deliveries") },
                then: onChanged,
              })
            }
          >
            {t("admin.ops.wh.send_test")}
          </Button>
        )}
      </div>
      <code className="gh-admin-ops-url">{w.url}</code>
      <div className="gh-admin-ops-lines">
        <span>
          {t("admin.ops.wh.events")} <strong>{all ? t("admin.ops.wh.all_events") : w.events.join(", ")}</strong>
        </span>
        <span>{t("admin.ops.wh.pending_n", { n: n(w.pending) })}</span>
      </div>
      <ActionError err={act.err} />
      <div className="gh-admin-ops-card-foot">
        {current ? <span className="gh-admin-muted">{t("admin.ops.wh.showing")}</span> : <a href={link("webhooks", w.id)}>{t("admin.ops.dash.see_deliveries")}</a>}
      </div>
    </article>
  );
}

/** The delivery log of one webhook, filtered by status, with redeliver (operator). */
function Deliveries({ hook, onChanged }: { hook: Webhook; onChanged: () => unknown }) {
  const { t, locale } = useUI();
  const { can } = useConsole();
  const ops = useOps();
  const route = useRoute();
  const when = useWhen();
  const status: StatusFilter = statuses.includes(route.query.status as StatusFilter) ? (route.query.status as StatusFilter) : "all";
  const selected = route.query.d && /^\d+$/.test(route.query.d) ? Number(route.query.d) : undefined;
  const list = useList<Delivery, { status: StatusFilter }>({
    filters: { status },
    load: async ({ cursor, filters, limit }) => localPage((await ops.deliveries(hook.id, filters.status === "all" ? "" : filters.status)).deliveries, cursor, limit),
  });
  useEffect(() => {
    if (list.filters.status !== status) list.setFilters({ status });
  }, [status]);
  const act = useAsyncAction();
  const n = (x: number) => new Intl.NumberFormat(locale).format(x);
  const counts: Partial<Record<StatusFilter, number>> = { pending: hook.pending, failed: hook.failed };
  const reload = async () => {
    await list.reload();
    await onChanged();
  };
  const redeliver = (d: Delivery) =>
    act.run(() => ops.redeliver(hook.id, d.id), { success: t("admin.ops.wh.redelivered", { event: d.event_type }), then: reload });
  const hrefFor = (d: Delivery) => linkWith({ status: status === "all" ? undefined : status, d: String(d.id) }, "webhooks", hook.id);
  const cols: Column<Delivery>[] = [
    { key: "created", header: t("admin.col.created"), cell: (d) => when.short(d.created_at), width: "s" },
    { key: "type", header: t("admin.ops.col.event_type"), cell: (d) => <code>{d.event_type}</code>, width: "m" },
    { key: "status", header: t("admin.col.status"), cell: (d) => <Badge tone={statusTone[d.status]}>{t(`admin.webhooks.status.${d.status}`)}</Badge>, width: "s" },
    { key: "attempts", header: t("admin.col.attempts"), cell: (d) => n(d.attempts), width: "xs", hideOnPhone: true },
    { key: "http", header: t("admin.ops.col.last_http"), cell: (d) => (d.last_status ? <code>{d.last_status}</code> : "—"), width: "xs" },
    { key: "next", header: t("admin.ops.col.next_attempt"), cell: (d) => (d.status === "pending" && d.next_at ? when.short(d.next_at) : "—"), width: "s", hideOnPhone: true },
    {
      key: "act",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      width: "s",
      cell: (d) =>
        !can("operator") ? null : d.status === "pending" ? (
          <span className="gh-admin-muted">{t("admin.ops.wh.queued")}</span>
        ) : (
          <Button small busy={act.busy} onClick={() => redeliver(d)} aria-label={t("admin.ops.wh.redeliver_named", { event: d.event_type, time: when.short(d.created_at) })}>
            {t("admin.ops.wh.redeliver")}
          </Button>
        ),
    },
  ];
  const chosen = selected !== undefined ? list.items.find((d) => d.id === selected) : undefined;
  return (
    <Split
      side={
        chosen ? (
          <DeliveryPanel
            key={chosen.id}
            d={chosen}
            onClose={() => (window.location.hash = linkWith({ status: status === "all" ? undefined : status }, "webhooks", hook.id))}
            onRedeliver={can("operator") && chosen.status !== "pending" ? () => redeliver(chosen) : undefined}
            busy={act.busy}
          />
        ) : undefined
      }
    >
      <Panel
        flush
        id="deliveries"
        title={t("admin.ops.wh.deliveries_for", { id: hook.id })}
        actions={
          <FilterChips
            label={t("admin.ops.wh.filter_status")}
            value={status}
            onChange={(s) => (window.location.hash = linkWith({ status: s === "all" ? undefined : s }, "webhooks", hook.id))}
            options={statuses.map((s) => ({ value: s, label: t(s === "all" ? "admin.ops.wh.all" : `admin.webhooks.status.${s}`), count: counts[s] }))}
          />
        }
      >
        <ActionError err={act.err} />
        {!list.ready ? (
          <Pending err={list.err} onRetry={list.reload} />
        ) : (
          <DataTable
            caption={t("admin.ops.wh.deliveries_for", { id: hook.id })}
            columns={cols}
            rows={list.items}
            rowKey={(d) => String(d.id)}
            rowHref={hrefFor}
            empty={<EmptyState title={t("admin.ops.wh.no_deliveries")} body={status !== "all" ? t("admin.ops.wh.no_deliveries_status") : undefined} />}
          />
        )}
      </Panel>
      <Pager {...list.pager} />
    </Split>
  );
}

/** One delivery: the body sent and what came back. */
function DeliveryPanel({ d, onClose, onRedeliver, busy }: { d: Delivery; onClose: () => void; onRedeliver?: () => void; busy: boolean }) {
  const { t, locale } = useUI();
  const when = useWhen();
  const n = (x: number) => new Intl.NumberFormat(locale).format(x);
  return (
    <SidePanel title={t("admin.ops.wh.delivery_title", { event: d.event_type })} onClose={onClose}>
      <div className="gh-admin-ops-card-head">
        <Badge tone={statusTone[d.status]}>{t(`admin.webhooks.status.${d.status}`)}</Badge>
        {d.last_status ? <Badge tone={d.last_status >= 200 && d.last_status < 300 ? "success" : "danger"}>HTTP {d.last_status}</Badge> : null}
      </div>
      {d.last_error && <p className="gh-admin-mono gh-admin-muted">{d.last_error}</p>}
      <Facts
        items={[
          { label: t("admin.ops.wh.message_id"), value: d.msg_id, mono: true },
          { label: t("admin.col.created"), value: when.full(d.created_at) },
          { label: t("admin.col.attempts"), value: n(d.attempts) },
          { label: t("admin.ops.wh.last_attempt"), value: when.full(d.last_attempt_at), hidden: !d.last_attempt_at },
          { label: t("admin.ops.col.next_attempt"), value: when.full(d.next_at), hidden: d.status !== "pending" || !d.next_at },
          { label: t("admin.ops.wh.delivered_at"), value: when.full(d.delivered_at), hidden: !d.delivered_at },
          { label: t("admin.ops.wh.retried_until"), value: when.full(d.expires_at), hidden: d.status !== "pending" },
        ]}
      />
      <h3 className="gh-admin-ops-label">{t("admin.ops.wh.request_body")}</h3>
      {d.payload ? <pre className="gh-admin-code">{JSON.stringify(d.payload, null, 2)}</pre> : <p className="gh-admin-muted">{t("admin.ops.wh.no_body")}</p>}
      {onRedeliver && (
        <div className="gh-admin-ops-actions">
          <Button small busy={busy} onClick={onRedeliver}>
            {t("admin.ops.wh.redeliver")}
          </Button>
        </div>
      )}
    </SidePanel>
  );
}
