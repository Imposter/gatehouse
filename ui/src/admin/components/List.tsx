import { Fragment, useId, type FormEvent, type ReactNode } from "react";
import { useUI } from "../../App";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { countText, formatNumber, type CountNoun } from "../format";
import { pageRange } from "../listMath";
import { buttonClass, EmptyState } from "./basics";
import { Icon } from "./Icon";

// The list pattern: ListToolbar (search, FilterChips, a count) above a DataTable, a Pager
// under it, and an EmptyState when nothing matches.

/**
 * The row above a list: a search box (live, or on Enter with onSubmit), any filters
 * (children), and the result count at the end ("6 clients", a polite live region). count is
 * the number and noun what it counts; note is muted text after it ("3 revoked or expired").
 */
export function ListToolbar({
  search,
  children,
  count,
  noun,
  note,
}: {
  search?: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; onSubmit?: () => void };
  children?: ReactNode;
  /** How many there are; left out while unknown. */
  count?: number;
  /** What count counts (admin.count.<noun>); needed with count. */
  noun?: CountNoun;
  note?: ReactNode;
}) {
  const { t, locale } = useUI();
  const id = useId();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    search?.onSubmit?.();
  };
  return (
    <div className="flex flex-wrap items-center gap-2.5">
      {search && (
        <form role="search" className="relative m-0 flex-[1_0_100%] md:flex-[0_1_18.75rem]" onSubmit={submit}>
          <label htmlFor={id} className="sr-only">
            {search.label}
          </label>
          <Icon name="search" className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input
            id={id}
            type="search"
            className="bg-input-background ps-9 [&::-webkit-search-cancel-button]:hidden"
            value={search.value}
            placeholder={search.placeholder ?? search.label}
            onChange={(e) => search.onChange(e.target.value)}
          />
        </form>
      )}
      {children}
      <span className="min-w-0 flex-1" />
      {(count !== undefined || note) && (
        <span className="text-[0.8125rem] whitespace-nowrap text-muted-foreground tabular-nums" aria-live="polite">
          {count !== undefined && noun && countText(t, count, noun, locale)}
          {count !== undefined && noun && note ? " · " : null}
          {note}
        </span>
      )}
    </div>
  );
}

/** Toggle chips for one filter (aria-pressed); exactly one is on. */
export function FilterChips<V extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: { value: V; label: string; count?: number }[];
  value: V;
  onChange: (v: V) => void;
}) {
  const { locale } = useUI();
  return (
    <div className="flex max-w-full gap-2 overflow-x-auto [scrollbar-width:none] md:flex-wrap" role="group" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className={cn(
            "inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full border border-border-strong bg-card px-3 text-[0.8125rem] whitespace-nowrap text-foreground transition-colors outline-none hover:bg-muted focus-visible:ring-[3px] focus-visible:ring-ring/50",
            "aria-pressed:border-primary aria-pressed:bg-bg-accent aria-pressed:font-medium aria-pressed:text-primary",
          )}
        >
          {o.label}
          {o.count !== undefined && <span className="text-muted-foreground tabular-nums [[aria-pressed=true]>&]:text-primary">{formatNumber(o.count, locale)}</span>}
        </button>
      ))}
    </div>
  );
}

/** A table column. cell renders the row's value; the first column (or primary) is the row header. */
export interface Column<T> {
  key: string;
  header: ReactNode;
  /** The cell. Nothing (undefined, null, "") shows a muted "—" (blank in an srHeader actions column). */
  cell: (row: T) => ReactNode;
  /** A share of the width: xs 8%, s 14%, m 20%, l 34%; the rest share what's left. */
  width?: "xs" | "s" | "m" | "l";
  /** Row actions sit at the end (and never wrap). */
  align?: "end";
  /** A number: at the end, tabular figures, one line. */
  numeric?: boolean;
  /**
   * One line, never wrapped or clipped: status pills, dates, actions. On by default for
   * align "end", numeric, an srHeader, and keys status, state, actions, when, created, updated.
   */
  nowrap?: boolean;
  /** Long text cut to one line with an ellipsis; this gives the whole text for its title. */
  truncate?: (row: T) => string | undefined;
  /** Left out at phone width (secondary detail). */
  hideOnPhone?: boolean;
  /** A screen-reader-only header (an actions column). */
  srHeader?: boolean;
}

const widths = { xs: "w-[8%]", s: "w-[14%]", m: "w-[20%]", l: "w-[34%]" };
const nowrapKeys = /^(status|state|actions?|when|time|created|updated|last_.*|.*_at)$/;

const isEmpty = (v: ReactNode) => v === undefined || v === null || v === "" || v === false;

/**
 * A table of typed rows (shadcn's Table), scrolling sideways inside its panel rather than
 * clipping. rowKey gives each row's ID; rowHref makes the row header a link there; empty
 * shows when there are no rows; selection adds a checkbox column (selected IDs and their
 * setter, with rowLabel naming each row for its checkbox). At phone width each row becomes
 * a card with its column names beside the values. expanded gives a row's details, shown in
 * a full-width row under it (the row's own button, with aria-expanded, opens and closes it).
 */
export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  rowHref,
  rowLabel,
  empty,
  selection,
  expanded,
}: {
  /** Names the table for screen readers. */
  caption: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  rowHref?: (row: T) => string | undefined;
  rowLabel?: (row: T) => string;
  empty?: ReactNode;
  selection?: { selected: Set<string>; onChange: (s: Set<string>) => void };
  /** The row's details when it is open (undefined when closed). */
  expanded?: (row: T) => ReactNode;
}) {
  const { t } = useUI();
  if (rows.length === 0) return <>{empty ?? <EmptyState title={t("admin.none")} />}</>;
  const keys = rows.map(rowKey);
  const all = selection && keys.every((k) => selection.selected.has(k));
  const some = selection && !all && keys.some((k) => selection.selected.has(k));
  const toggle = (k: string, on: boolean) => {
    if (!selection) return;
    const s = new Set(selection.selected);
    if (on) s.add(k);
    else s.delete(k);
    selection.onChange(s);
  };
  const end = (c: Column<T>) => c.align === "end" || c.numeric;
  const nowrap = (c: Column<T>) => c.nowrap ?? (end(c) || c.srHeader || nowrapKeys.test(c.key));
  const cls = (c: Column<T>) =>
    cn(
      c.width && widths[c.width],
      end(c) && "text-end",
      c.numeric && "tabular-nums",
      nowrap(c) ? "whitespace-nowrap" : "whitespace-normal break-words",
      c.hideOnPhone && "max-md:hidden",
    );
  // At phone width: the header row hides and each row is a card of label–value lines.
  const phoneCell = "max-md:flex max-md:w-auto max-md:max-w-none max-md:items-center max-md:justify-between max-md:gap-3 max-md:border-0 max-md:px-0 max-md:py-1 max-md:text-end";
  const phoneLabel = "max-md:before:shrink-0 max-md:before:text-start max-md:before:text-[0.8125rem] max-md:before:text-muted-foreground max-md:before:content-[attr(data-label)]";
  const content = (c: Column<T>, r: T) => {
    const v = c.cell(r);
    // An empty actions column (srHeader) stays blank: no action for this row isn't a missing value.
    if (isEmpty(v)) return c.srHeader ? null : <span className="text-muted-foreground">—</span>;
    if (c.truncate) {
      return (
        <span className="block max-w-80 min-w-0 truncate max-md:max-w-[60vw]" title={c.truncate(r)}>
          {v}
        </span>
      );
    }
    return v;
  };
  return (
    <div data-gh-table className="min-w-0 [&>[data-slot=table-container]]:overflow-x-auto">
      <Table className="max-md:block">
        <caption className="sr-only">{caption}</caption>
        <TableHeader className="bg-surface-sunken max-md:sr-only">
          <TableRow className="border-border-subtle hover:bg-transparent">
            {selection && (
              <TableHead className="w-11 ps-4 pe-0">
                <Checkbox
                  aria-label={t("admin.list.select_all")}
                  checked={all ? true : some ? "indeterminate" : false}
                  onCheckedChange={(on) =>
                    selection.onChange(on === true ? new Set([...selection.selected, ...keys]) : new Set([...selection.selected].filter((k) => !keys.includes(k))))
                  }
                />
              </TableHead>
            )}
            {columns.map((c) => (
              <TableHead key={c.key} scope="col" className={cn("h-10 px-4 text-xs font-medium text-muted-foreground first:ps-4", cls(c), "whitespace-nowrap")}>
                {c.srHeader ? <span className="sr-only">{c.header}</span> : c.header}
              </TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody className="max-md:block">
          {rows.map((r, i) => {
            const k = keys[i];
            const href = rowHref?.(r);
            const sel = selection?.selected.has(k);
            const more = expanded?.(r);
            return (
              <Fragment key={k}>
                <TableRow
                  aria-selected={selection ? sel : undefined}
                  data-state={sel ? "selected" : undefined}
                  data-expanded={!isEmpty(more) || undefined}
                  className="border-border-subtle data-[expanded=true]:bg-bg-accent/60 data-[state=selected]:bg-bg-accent max-md:block max-md:px-4 max-md:py-2.5 max-md:hover:bg-transparent"
                >
                  {selection && (
                    <TableCell className={cn("w-11 ps-4 pe-0", phoneCell)}>
                      <Checkbox aria-label={t("admin.list.select_row", { name: rowLabel?.(r) ?? k })} checked={!!sel} onCheckedChange={(on) => toggle(k, on === true)} />
                    </TableCell>
                  )}
                  {columns.map((c, j) => {
                    const label = typeof c.header === "string" && !c.srHeader ? c.header : undefined;
                    const v = content(c, r);
                    if (j === 0) {
                      return (
                        <th
                          key={c.key}
                          scope="row"
                          className={cn("p-2 px-4 text-start align-middle font-medium text-foreground", cls(c), phoneCell, "max-md:justify-start max-md:text-start max-md:text-[0.9375rem]", c.hideOnPhone && "max-md:hidden")}
                          data-label={label}
                        >
                          {href ? (
                            <a className="gh-admin-rowlink font-semibold text-primary" href={href}>
                              {v}
                            </a>
                          ) : (
                            v
                          )}
                        </th>
                      );
                    }
                    return (
                      <TableCell key={c.key} className={cn("px-4 py-2.5", cls(c), phoneCell, label && phoneLabel, "max-md:whitespace-normal", c.hideOnPhone && "max-md:hidden")} data-label={label}>
                        {v}
                      </TableCell>
                    );
                  })}
                </TableRow>
                {!isEmpty(more) && (
                  <TableRow className="border-border-subtle bg-card hover:bg-transparent max-md:block">
                    <TableCell colSpan={columns.length + (selection ? 1 : 0)} className="p-0 whitespace-normal max-md:block">
                      {more}
                    </TableCell>
                  </TableRow>
                )}
              </Fragment>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

/** Pager state, as useList's `pager` gives it. */
export interface PagerProps {
  /** The page, from 0. */
  index: number;
  size: number;
  /** Rows on this page. */
  count: number;
  total?: number;
  hasNewer: boolean;
  hasOlder: boolean;
  onNewer: () => void;
  onOlder: () => void;
  busy?: boolean;
}

/** "1–50 of 1,284", with Newer and Older (cursor paging); the buttons only when there is another page. */
export function Pager(p: PagerProps) {
  const { t, locale } = useUI();
  if (!p.hasNewer && !p.hasOlder && p.count === 0) return null;
  const r = pageRange(p.index, p.size, p.count, p.total);
  const n = (x: number) => formatNumber(x, locale);
  const text = r.total !== undefined ? t("admin.pager.range", { from: n(r.from), to: n(r.to), total: n(r.total) }) : t("admin.pager.range_open", { from: n(r.from), to: n(r.to) });
  return (
    <nav className="flex flex-wrap items-center justify-between gap-2 text-[0.8125rem] text-muted-foreground" aria-label={t("admin.pager.label")}>
      <span aria-live="polite" className="tabular-nums">
        {text}
      </span>
      {(p.hasNewer || p.hasOlder) && (
        <span className="flex gap-2">
          <button type="button" className={buttonClass("secondary", true)} disabled={!p.hasNewer || p.busy} onClick={p.onNewer}>
            {t("admin.newer")}
          </button>
          <button type="button" className={buttonClass("secondary", true)} disabled={!p.hasOlder || p.busy} onClick={p.onOlder}>
            {t("admin.older")}
          </button>
        </span>
      )}
    </nav>
  );
}
