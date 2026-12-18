import { createContext, useContext, useEffect } from "react";
import { go } from "../api";
import type { AdminApi, ConsoleSession, Level } from "./adminApi";
import type { Route } from "./route";

// The console's shared state: the session and API, the current route, and the shell's
// page metadata (breadcrumbs and title). Views read these through the hooks below.

export interface ConsoleCtx {
  session: ConsoleSession;
  api: AdminApi;
  /** Whether the caller's level covers a level. */
  can: (l: Level) => boolean;
}

export const ConsoleContext = createContext<ConsoleCtx | null>(null);

/** The console's session, API and level check. */
export function useConsole(): ConsoleCtx {
  const c = useContext(ConsoleContext);
  if (!c) throw new Error("outside the console");
  return c;
}

export const RouteContext = createContext<Route>({ section: "dashboard", rest: [], query: {} });

/** The current route (#/section/id/tab?query). */
export const useRoute = () => useContext(RouteContext);

/** One step of the breadcrumb trail; the last one is the current page and has no link. */
export interface Crumb {
  label: string;
  href?: string;
}

/** What a view tells the shell about itself. */
export interface PageMeta {
  /** The document title's first part (" · Admin console" follows). */
  title: string;
  /** The breadcrumb trail, current page last. Defaults to the title alone. */
  crumbs?: Crumb[];
}

export const PageMetaContext = createContext<(m: PageMeta) => void>(() => {});

/**
 * Sets the top bar's breadcrumbs and the document title for as long as the view is shown.
 * Call it once at the top of every view, before any early return:
 *   usePage({ title: user.name, crumbs: [{ label: t("admin.nav.users"), href: link("users") }, { label: user.name }] })
 */
export function usePage(meta: PageMeta) {
  const set = useContext(PageMetaContext);
  const key = JSON.stringify(meta);
  useEffect(() => set(meta), [key]);
}

const returnKey = "gh-admin-return";

/** Signs in again (or with a second step), back to this view afterwards. */
export function signIn(url: string) {
  try {
    sessionStorage.setItem(returnKey, window.location.hash);
  } catch {
    /* storage off: back to the dashboard */
  }
  go(url);
}

/** The view to go back to after signing in again, once. */
export function restoreView() {
  try {
    const h = sessionStorage.getItem(returnKey);
    sessionStorage.removeItem(returnKey);
    if (h && !window.location.hash) window.location.hash = h;
  } catch {
    /* storage off */
  }
}
