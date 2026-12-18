import { useEffect, useRef, useState } from "react";
import { ApiError, go } from "../../api";
import { currentCursor, firstPage, newer, older, pageIndex, type CursorStack } from "../listMath";
import { reauthOf } from "./ActionError";
import { useReauth } from "./Dialog";
import { useToast, type ToastOptions } from "./Toast";
import type { PagerProps } from "./List";

/** A signed-out session: straight to sign-in (and back). */
function signedOut(e: unknown) {
  if (e instanceof ApiError && e.code === "login_required" && e.loginUrl) {
    go(e.loginUrl);
    return true;
  }
  return false;
}

export interface RunOptions<T> {
  /** A success toast: text, or text from the result. */
  success?: string | ((result: T) => string);
  /** The toast's follow-up link. */
  toast?: ToastOptions;
  /** After success (reload, close a dialog). */
  then?: (result: T) => unknown;
  /**
   * Show a fresh-sign-in error inline (ActionError's "Sign in again") rather than opening
   * the "Confirm it's you" dialog: for actions already inside a dialog.
   */
  inline?: boolean;
  /** What the action is, for the "Confirm it's you" dialog ("Resetting MFA for Lee Chen"). */
  action?: string;
}

/**
 * One action's state, wired the same way everywhere: busy while it runs, its error for
 * <ActionError err={act.err} />, a success toast, and the "Confirm it's you" dialog when the
 * API answers reauth_required or mfa_required. run() resolves true when it succeeded.
 *
 *   const act = useAsyncAction();
 *   <Button busy={act.busy} onClick={() => act.run(() => api.unlock(id), { success: t("admin.users.unlocked"), then: reload })}>
 */
export function useAsyncAction() {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>();
  const toast = useToast();
  const reauth = useReauth();
  const alive = useRef(true);
  useEffect(
    () => () => {
      alive.current = false;
    },
    [],
  );
  async function run<T>(f: () => Promise<T>, opts: RunOptions<T> = {}): Promise<boolean> {
    setBusy(true);
    setErr(undefined);
    try {
      const r = await f();
      if (opts.success) toast(typeof opts.success === "function" ? opts.success(r) : opts.success, opts.toast);
      await opts.then?.(r);
      return true;
    } catch (e) {
      if (signedOut(e)) return false;
      const re = reauthOf(e);
      if (re && !opts.inline) reauth({ ...re, action: opts.action });
      else if (alive.current) setErr(e);
      return false;
    } finally {
      if (alive.current) setBusy(false);
    }
  }
  return { busy, err, run, clear: () => setErr(undefined) };
}

/** Loads data for a view, and reloads it on demand (signed out: to sign-in). */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T>();
  const [err, setErr] = useState<unknown>();
  const seq = useRef(0);
  const reload = () => {
    const n = ++seq.current;
    return load().then(
      (d) => {
        if (n !== seq.current) return;
        setErr(undefined);
        setData(d);
      },
      (e) => {
        if (n !== seq.current || signedOut(e)) return;
        setErr(e);
      },
    );
  };
  useEffect(() => {
    reload();
  }, deps);
  return { data, err, reload, setData };
}

/** One page from the API: its rows, the cursor of the next (older) page, and the total if known. */
export interface ListPage<T> {
  items: T[];
  next?: string;
  total?: number;
}

/**
 * A paged, filtered list. load gets the page's cursor, the filters and the page size; for
 * an API that returns everything, wrap it in localPage(all, cursor, limit). Changing a
 * filter goes back to the first page. Spread `pager` into <Pager />.
 *
 *   const list = useList({ filters: { q: "", status: "all" }, load: ({ cursor, filters, limit }) => api.usersPage({ ...filters, cursor, limit }) });
 */
export function useList<T, F extends Record<string, string | boolean | undefined>>(opts: {
  filters: F;
  load: (args: { cursor?: string; filters: F; limit: number }) => Promise<ListPage<T>>;
  limit?: number;
  /** Reload when these change (besides the filters and the page). */
  deps?: unknown[];
}) {
  const limit = opts.limit ?? 50;
  const [filters, setFiltersState] = useState<F>(opts.filters);
  const [stack, setStack] = useState<CursorStack>(firstPage);
  const [page, setPage] = useState<ListPage<T>>();
  const [err, setErr] = useState<unknown>();
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  const load = () => {
    const n = ++seq.current;
    setLoading(true);
    return opts.load({ cursor: currentCursor(stack), filters, limit }).then(
      (p) => {
        if (n !== seq.current) return;
        setErr(undefined);
        setPage(p);
        setLoading(false);
      },
      (e) => {
        if (n !== seq.current || signedOut(e)) return;
        setErr(e);
        setLoading(false);
      },
    );
  };
  useEffect(() => {
    load();
  }, [JSON.stringify(filters), stack, ...(opts.deps ?? [])]);
  const setFilters = (f: Partial<F>) => {
    setFiltersState((old) => ({ ...old, ...f }));
    setStack(firstPage());
  };
  const items = page?.items ?? [];
  const pager: PagerProps = {
    index: pageIndex(stack),
    size: limit,
    count: items.length,
    // Past the last page the total is known even when the API doesn't count ("1–18 of 18").
    // Only once the page for this stack has arrived: while one loads, page is the old one.
    total: page?.total ?? (page && !page.next && !loading ? pageIndex(stack) * limit + items.length : undefined),
    hasNewer: stack.length > 1,
    hasOlder: !!page?.next,
    busy: loading,
    onNewer: () => setStack((s) => newer(s)),
    onOlder: () => page?.next && setStack((s) => older(s, page.next!)),
  };
  return {
    /** The page's rows (empty while the first page loads). */
    items,
    /** Whether the first page has arrived. */
    ready: page !== undefined,
    total: page?.total,
    err,
    loading,
    filters,
    /** Sets some filters and goes back to the first page. */
    setFilters,
    /** Loads the current page again (after a change). */
    reload: load,
    /** Back to the first page. */
    reset: () => setStack(firstPage()),
    pager,
  };
}
