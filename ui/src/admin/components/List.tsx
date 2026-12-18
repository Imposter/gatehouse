import { useId, useState, type FormEvent, type ReactNode } from "react";
import { useUI } from "../../App";
import { pageRange } from "../listMath";
import { EmptyState } from "./basics";

// The list pattern: ListToolbar (search, FilterChips, a count) above a DataTable, a Pager
// under it, and an EmptyState when nothing matches.

/**
 * The row above a list: a search box (live, or on Enter with onSubmit), any filters
 * (children), and the result count at the end (a polite live region).
 */
export function ListToolbar({
  search,
  children,
  count,
}: {
  search?: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; onSubmit?: () => void };
  children?: ReactNode;
  count?: ReactNode;
}) {
  const id = useId();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    search?.onSubmit?.();
  };
  return (
    <div className="gh-admin-toolbar">
      {search && (
        <form role="search" className="gh-admin-toolbar-search" onSubmit={submit}>
          <label htmlFor={id} className="gh-admin-sr">
            {search.label}
          </label>
          <input id={id} className="gh-input" type="search" value={search.value} placeholder={search.placeholder ?? search.label} onChange={(e) => search.onChange(e.target.value)} />
        </form>
      )}
      {children}
      <span className="gh-admin-grow" />
      {count !== undefined && (
        <span className="gh-admin-toolbar-count" aria-live="polite">
          {count}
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
  return (
    <div className="gh-admin-filterchips" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" className="gh-admin-filterchip" aria-pressed={value === o.value} onClick={() => onChange(o.value)}>
          {o.label}
          {o.count !== undefined && <span className="gh-admin-filterchip-count">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

/** A table column. cell renders the row's value; the first column (or primary) is the row header. */
export interface Column<T> {
  key: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  /** A share of the width: xs 8%, s 14%, m 20%, l 34%; the rest share what's left. */
  width?: "xs" | "s" | "m" | "l";
  /** Numbers and row actions sit at the end. */
  align?: "end";
  /** Left out at phone width (secondary detail). */
  hideOnPhone?: boolean;
  /** A screen-reader-only header (an actions column). */
  srHeader?: boolean;
}

/**
 * A table of typed rows. rowKey gives each row's ID; rowHref makes the row header a link
 * there; empty shows when there are no rows; selection adds a checkbox column (selected IDs
 * and their setter, with rowLabel naming each row for its checkbox). At phone width each row
 * becomes a card with its column names beside the values.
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
  const cls = (c: Column<T>) =>
    [c.width ? `gh-admin-col-${c.width}` : "", c.align === "end" ? "gh-admin-end" : "", c.hideOnPhone ? "gh-admin-phone-hide" : ""].filter(Boolean).join(" ") || undefined;
  return (
    <div className="gh-admin-tablewrap">
      <table className="gh-admin-table">
        <caption className="gh-admin-sr">{caption}</caption>
        <thead>
          <tr>
            {selection && (
              <th scope="col" className="gh-admin-col-check">
                <input
                  type="checkbox"
                  aria-label={t("admin.list.select_all")}
                  checked={!!all}
                  ref={(el) => {
                    if (el) el.indeterminate = !!some;
                  }}
                  onChange={(e) => selection.onChange(e.target.checked ? new Set([...selection.selected, ...keys]) : new Set([...selection.selected].filter((k) => !keys.includes(k))))}
                />
              </th>
            )}
            {columns.map((c) => (
              <th key={c.key} scope="col" className={cls(c)}>
                {c.srHeader ? <span className="gh-admin-sr">{c.header}</span> : c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => {
            const k = keys[i];
            const href = rowHref?.(r);
            return (
              <tr key={k} aria-selected={selection ? selection.selected.has(k) : undefined}>
                {selection && (
                  <td className="gh-admin-col-check">
                    <input type="checkbox" aria-label={t("admin.list.select_row", { name: rowLabel?.(r) ?? k })} checked={selection.selected.has(k)} onChange={(e) => toggle(k, e.target.checked)} />
                  </td>
                )}
                {columns.map((c, j) => {
                  const v = c.cell(r);
                  const label = typeof c.header === "string" && !c.srHeader ? c.header : undefined;
                  return j === 0 ? (
                    <th key={c.key} scope="row" className={cls(c)} data-label={label}>
                      {href ? (
                        <a className="gh-admin-rowlink" href={href}>
                          {v}
                        </a>
                      ) : (
                        v
                      )}
                    </th>
                  ) : (
                    <td key={c.key} className={cls(c)} data-label={label}>
                      {v}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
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

/** "1–50 of 1,284", with Newer and Older (cursor paging). Hidden when there is one page. */
export function Pager(p: PagerProps) {
  const { t, locale } = useUI();
  const [n] = useState(() => new Intl.NumberFormat(locale));
  if (!p.hasNewer && !p.hasOlder && p.count === 0) return null;
  const r = pageRange(p.index, p.size, p.count, p.total);
  const text =
    r.total !== undefined
      ? t("admin.pager.range", { from: n.format(r.from), to: n.format(r.to), total: n.format(r.total) })
      : t("admin.pager.range_open", { from: n.format(r.from), to: n.format(r.to) });
  return (
    <nav className="gh-admin-pager" aria-label={t("admin.pager.label")}>
      <span aria-live="polite">{text}</span>
      {(p.hasNewer || p.hasOlder) && (
        <span className="gh-admin-pager-buttons">
          <button type="button" className="gh-button gh-button-small" disabled={!p.hasNewer || p.busy} onClick={p.onNewer}>
            {t("admin.newer")}
          </button>
          <button type="button" className="gh-button gh-button-small" disabled={!p.hasOlder || p.busy} onClick={p.onOlder}>
            {t("admin.older")}
          </button>
        </span>
      )}
    </nav>
  );
}
