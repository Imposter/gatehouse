import { useEffect } from "react";
import { useUI } from "../App";
import { cn } from "@/lib/utils";
import { useOps, type AuditEventName, type Delivery, type Webhook } from "./api/ops";
import { useConsole, useRoute, usePage } from "./context";
import {
  ActionError,
  Badge,
  Button,
  DataTable,
  EmptyState,
  Facts,
  FilterChips,
  Icon,
  localPage,
  Muted,
  PageHeader,
  Pager,
  Panel,
  Pending,
  StatusBadge,
  useAsyncAction,
  useFormat,
  useList,
  useLoad,
  WhenCell,
  type Column,
  type Tone,
} from "./components";
import { describeSubscription, webhookTypeLabel } from "./events";
import { link, linkWith } from "./route";
import { BlockLabel, CodeBlock } from "./pages/opsParts";

type StatusFilter = "all" | "pending" | "failed" | "delivered";
const statuses: StatusFilter[] = ["all", "pending", "failed", "delivered"];

/**
 * Webhooks: a card per endpoint, and the chosen one's deliveries (#/webhooks/<id>?status=failed),
 * with one delivery's request and response opened under its row (&d=<delivery ID>).
 */
export function Webhooks({ id: open }: { id?: string }) {
  const { t } = useUI();
  const ops = useOps();
  const { session } = useConsole();
  usePage({ title: open ? open : t("admin.nav.webhooks"), crumbs: open ? [{ label: t("admin.nav.webhooks"), href: link("webhooks") }, { label: open }] : undefined });
  const { data, err, reload } = useLoad(() => ops.webhooks());
  // Which group each event type is in, for describing subscriptions; without it they're listed.
  const known = useLoad(() => ops.auditEvents().then((r) => r.events).catch(() => [] as AuditEventName[])).data;
  const hooks = data?.webhooks;
  const current = hooks?.find((w) => w.id === open);
  return (
    <>
      <PageHeader title={t("admin.nav.webhooks")} subtitle={session.realm ? t("admin.ops.wh.subtitle", { realm: session.realm }) : t("admin.ops.wh.subtitle_plain")} />
      {!hooks ? (
        <Pending err={err} onRetry={reload} />
      ) : hooks.length === 0 ? (
        <EmptyState title={t("admin.webhooks.none")} body={t("admin.ops.wh.none_body")} />
      ) : (
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-2" aria-label={t("admin.nav.webhooks")}>
          {hooks.map((w) => (
            <WebhookCard key={w.id} hook={w} known={known} current={w.id === open} onChanged={reload} />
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

/** A plural message whose number is {count}. */
function usePlural() {
  const { t } = useUI();
  const f = useFormat();
  return (key: string, x: number, vars: Record<string, string> = {}) => t(key, { ...vars, n: String(x), count: f.number(x) });
}

/** What a webhook is sent, in words: "All events", or "Sign-in (all), Users (all) and MFA reset · 11 types". */
function SubscriptionText({ events, known }: { events: string[]; known?: AuditEventName[] }) {
  const { t, locale } = useUI();
  const plural = usePlural();
  const s = describeSubscription(events, t, known);
  if (s.all) return <>{t("admin.ops.wh.all_events")}</>;
  const parts = [...s.groups.map((g) => t("admin.ops.wh.group_all", { group: t(`admin.ops.event_group.${g}`) })), ...s.types];
  let text: string;
  try {
    text = new Intl.ListFormat(locale, { type: "conjunction" }).format(parts);
  } catch {
    text = parts.join(", ");
  }
  return (
    <>
      <span title={events.join(", ")}>{text}</span>
      {s.count > 1 && <Muted> · {plural("admin.ops.wh.types_count", s.count)}</Muted>}
    </>
  );
}

/** One endpoint: health, URL, events, and Send test (operator). */
function WebhookCard({ hook: w, known, current, onChanged }: { hook: Webhook; known?: AuditEventName[]; current: boolean; onChanged: () => unknown }) {
  const { t } = useUI();
  const { can } = useConsole();
  const ops = useOps();
  const act = useAsyncAction();
  const plural = usePlural();
  const health = healthOf(w);
  const hid = `wh-${w.id}`;
  return (
    <article
      className={cn("flex min-w-0 flex-col gap-3 rounded-xl border bg-card p-5 text-card-foreground shadow-panel max-md:p-4", current && "border-primary ring-1 ring-primary")}
      aria-labelledby={hid}
      aria-current={current ? "true" : undefined}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h2 id={hid} className="m-0 font-heading text-[0.9375rem] font-semibold break-all text-foreground">
          {w.id}
        </h2>
        <Badge tone={health.tone}>{t(health.label)}</Badge>
        {w.failed > 0 && <Badge tone="danger">{plural("admin.ops.wh.failed_count", w.failed)}</Badge>}
        {w.include_pii && <Badge tone="info">{t("admin.ops.wh.pii")}</Badge>}
        <span className="min-w-0 flex-1" />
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
      <code className="block rounded-md border border-border-subtle bg-surface-sunken px-3 py-2 font-mono text-[0.8125rem] break-all text-foreground">{w.url}</code>
      <div className="flex flex-col gap-0.5 text-[0.8125rem]">
        <span>
          <Muted>{t("admin.ops.wh.events")}</Muted> <SubscriptionText events={w.events} known={known} />
        </span>
        <Muted>{plural("admin.ops.wh.waiting_count", w.pending)}</Muted>
      </div>
      <ActionError err={act.err} />
      <div className="text-sm">
        {current ? (
          <a href="#deliveries" onClick={(e) => (e.preventDefault(), document.getElementById("deliveries")?.scrollIntoView({ block: "start" }))} className="font-semibold no-underline hover:underline">
            {t("admin.ops.wh.showing")}
          </a>
        ) : (
          <a href={link("webhooks", w.id)} className="font-semibold no-underline hover:underline">
            {t("admin.ops.dash.see_deliveries")}
          </a>
        )}
      </div>
    </article>
  );
}

/** The delivery log of one webhook, filtered by status, with redeliver (operator). */
function Deliveries({ hook, onChanged }: { hook: Webhook; onChanged: () => unknown }) {
  const { t } = useUI();
  const f = useFormat();
  const { can } = useConsole();
  const ops = useOps();
  const route = useRoute();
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
  const counts: Partial<Record<StatusFilter, number>> = { pending: hook.pending, failed: hook.failed };
  const reload = async () => {
    await list.reload();
    await onChanged();
  };
  const label = (d: Delivery) => webhookTypeLabel(d.event_type, t);
  const redeliver = (d: Delivery) => act.run(() => ops.redeliver(hook.id, d.id), { success: t("admin.ops.wh.redelivered", { event: label(d) }), then: reload });
  const statusQuery = status === "all" ? undefined : status;
  const toggle = (d: Delivery) => (window.location.hash = linkWith({ status: statusQuery, d: selected === d.id ? undefined : String(d.id) }, "webhooks", hook.id));
  const cols: Column<Delivery>[] = [
    {
      key: "created",
      header: t("admin.col.created"),
      cell: (d) => {
        const open = selected === d.id;
        return (
          <button
            type="button"
            className="-ms-1 inline-flex items-center gap-1.5 rounded-md px-1 py-0.5 font-normal whitespace-nowrap text-foreground outline-none hover:bg-muted focus-visible:ring-[3px] focus-visible:ring-ring/50"
            aria-expanded={open}
            aria-controls={open ? `delivery-${d.id}` : undefined}
            aria-label={t(open ? "admin.ops.wh.hide_delivery" : "admin.ops.wh.show_delivery", { event: label(d), time: f.when(d.created_at).full })}
            onClick={() => toggle(d)}
          >
            <Icon name="chevronDown" className={cn("text-muted-foreground transition-transform", !open && "-rotate-90 rtl:rotate-90", open && "text-primary")} />
            <WhenCell unix={d.created_at} />
          </button>
        );
      },
    },
    {
      key: "type",
      header: t("admin.ops.col.event_type"),
      cell: (d) => (
        <span className="whitespace-nowrap" title={d.event_type}>
          {label(d)}
        </span>
      ),
      nowrap: true,
    },
    { key: "status", header: t("admin.col.status"), cell: (d) => <StatusBadge status={d.status} /> },
    { key: "attempts", header: t("admin.col.attempts"), cell: (d) => f.number(d.attempts), numeric: true, hideOnPhone: true },
    { key: "last_http", header: t("admin.ops.col.last_http"), cell: (d) => (d.last_status ? <code className="font-mono text-[0.8125rem]">{d.last_status}</code> : null), numeric: true },
    { key: "next_at", header: t("admin.ops.col.next_attempt"), cell: (d) => (d.status === "pending" && d.next_at ? <WhenCell unix={d.next_at} /> : null), hideOnPhone: true },
    {
      key: "actions",
      header: t("admin.actions"),
      srHeader: true,
      align: "end",
      cell: (d) =>
        !can("operator") ? null : d.status === "pending" ? (
          <Button small disabled>
            {t("admin.ops.wh.queued")}
          </Button>
        ) : (
          <Button small busy={act.busy} onClick={() => redeliver(d)} aria-label={t("admin.ops.wh.redeliver_named", { event: label(d), time: f.when(d.created_at).short })}>
            {t("admin.ops.wh.redeliver")}
          </Button>
        ),
    },
  ];
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <Panel
        flush
        id="deliveries"
        title={t("admin.ops.wh.deliveries_for", { id: hook.id })}
        actions={
          <FilterChips
            label={t("admin.ops.wh.filter_status")}
            value={status}
            onChange={(s) => (window.location.hash = linkWith({ status: s === "all" ? undefined : s }, "webhooks", hook.id))}
            options={statuses.map((s) => ({ value: s, label: s === "all" ? t("admin.ops.wh.all") : f.status(s), count: counts[s] }))}
          />
        }
      >
        {act.err !== undefined && (
          <div className="px-4 pb-3">
            <ActionError err={act.err} />
          </div>
        )}
        {!list.ready ? (
          <div className="px-4">
            <Pending err={list.err} onRetry={list.reload} />
          </div>
        ) : (
          <DataTable
            caption={t("admin.ops.wh.deliveries_for", { id: hook.id })}
            columns={cols}
            rows={list.items}
            rowKey={(d) => String(d.id)}
            expanded={(d) => (d.id === selected ? <DeliveryDetail d={d} /> : undefined)}
            empty={
              <div className="p-4">
                <EmptyState title={t("admin.ops.wh.no_deliveries")} body={status !== "all" ? t("admin.ops.wh.no_deliveries_status") : undefined} />
              </div>
            }
          />
        )}
      </Panel>
      <Pager {...list.pager} />
    </div>
  );
}

/** One delivery, opened under its row: the body sent, and what came back. */
function DeliveryDetail({ d }: { d: Delivery }) {
  const { t } = useUI();
  const f = useFormat();
  const ok = !!d.last_status && d.last_status >= 200 && d.last_status < 300;
  return (
    <div id={`delivery-${d.id}`} role="region" aria-label={t("admin.ops.wh.delivery_title", { event: webhookTypeLabel(d.event_type, t) })} className="grid grid-cols-1 gap-4 p-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
      <div className="flex min-w-0 flex-col gap-2">
        <BlockLabel>{t("admin.ops.wh.request_body")}</BlockLabel>
        {d.payload ? <CodeBlock label={t("admin.ops.wh.request_body")}>{JSON.stringify(d.payload, null, 2)}</CodeBlock> : <Muted>{t("admin.ops.wh.no_body")}</Muted>}
      </div>
      <div className="flex min-w-0 flex-col gap-2">
        <BlockLabel>{t("admin.ops.wh.response")}</BlockLabel>
        <div className="flex flex-col gap-3 rounded-md border border-border-subtle p-3 text-[0.8125rem]">
          <div className="flex flex-wrap items-center gap-2">
            {d.last_status ? <Badge tone={ok ? "success" : "danger"}>{t("admin.ops.wh.http", { status: String(d.last_status) })}</Badge> : <Muted>{t("admin.ops.wh.no_response")}</Muted>}
          </div>
          {d.last_error && <p className="m-0 font-mono text-xs break-words whitespace-pre-wrap text-muted-foreground">{d.last_error}</p>}
          <Facts
            items={[
              { label: t("admin.ops.wh.message_id"), value: d.msg_id, mono: true },
              { label: t("admin.col.attempts"), value: f.number(d.attempts) },
              { label: t("admin.ops.wh.last_attempt"), value: d.last_attempt_at ? <WhenCell unix={d.last_attempt_at} /> : null, hidden: !d.last_attempt_at },
              { label: t("admin.ops.col.next_attempt"), value: <WhenCell unix={d.next_at} />, hidden: d.status !== "pending" || !d.next_at },
              { label: t("admin.ops.wh.delivered_at"), value: <WhenCell unix={d.delivered_at} />, hidden: !d.delivered_at },
              { label: t("admin.ops.wh.retried_until"), value: <WhenCell unix={d.expires_at} />, hidden: d.status !== "pending" },
            ]}
          />
        </div>
      </div>
    </div>
  );
}
