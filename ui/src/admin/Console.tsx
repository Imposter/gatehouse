import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { ApiError } from "../api";
import { errorCode } from "../ui";
import { adminApi, covers, type ConsoleSession, type Dashboard as Stats, type Level } from "./adminApi";
import { ConsoleContext, PageMetaContext, restoreView, RouteContext, signIn, type Crumb, type PageMeta } from "./context";
import { TooltipProvider } from "@/components/ui/tooltip";
import { EmptyState, Loading, ReauthProvider, ToastProvider } from "./components";
import { parseRoute, link } from "./route";
import { sectionLabel, Shell } from "./Shell";
import { Dashboard } from "./Dashboard";
import { UserDetail, Users } from "./Users";
import { GroupDetail, Groups } from "./Directory";
import { OrgDetail, Orgs } from "./Organizations";
import { Clients } from "./pages/Clients";
import { ClientEditor } from "./pages/ClientEditor";
import { ResourceEditor, Resources } from "./pages/Resources";
import { RoleEditor, Roles } from "./pages/Roles";
import { Webhooks } from "./Webhooks";
import { Saml } from "./Saml";
import { Audit } from "./Audit";
import { Settings } from "./Settings";
import { Features } from "./Features";
import { Directories } from "./Directories";
import { Grants } from "./Grants";
import "./admin.css";

// The admin console: <issuer>/admin/. One page; the hash says which view
// ("#/users/<id>/<tab>", route.ts). It signs in like any other page (the console's own
// sign-in, /admin/login), then calls the admin API with the session and its CSRF token.
// What it offers follows the caller's level; the server checks every call all the same.
//
// Views live in the Shell (Shell.tsx). Each calls usePage({ title, crumbs }) for the
// breadcrumbs and the document title; until it does, they come from the section's name.

export { useConsole, useRoute, usePage, signIn, type Crumb, type PageMeta } from "./context";
export { link } from "./route";

export function Console() {
  const { t, setTheme } = useUI();
  const [session, setSession] = useState<ConsoleSession>();
  const [err, setErr] = useState<string>();
  const [hash, setHash] = useState(() => {
    restoreView();
    return window.location.hash;
  });
  // The console's page: its background, and base.css's element rules undone (admin.css).
  useEffect(() => {
    document.body.classList.add("gh-admin-body");
    return () => document.body.classList.remove("gh-admin-body");
  }, []);
  useEffect(() => {
    const on = () => setHash(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  useEffect(() => {
    adminApi("")
      .session()
      .then(
        (s) => {
          setTheme(s.theme || "default");
          setSession(s);
        },
        (e) => {
          setTheme("default");
          if (e instanceof ApiError && e.loginUrl && (e.code === "login_required" || e.code === "mfa_required")) return signIn(e.loginUrl);
          setErr(errorCode(e));
        },
      );
  }, []);
  const ctx = useMemo(() => session && { session, api: adminApi(session.csrf), can: (l: Level) => covers(session.level, l) }, [session]);
  const route = useMemo(() => parseRoute(hash), [hash]);
  const [stats, setStats] = useState<Stats>();
  useEffect(() => {
    ctx?.api.stats().then(setStats, () => {});
  }, [ctx]);
  // The page's metadata, for the route (section and item) it was set on.
  const pageKey = `${route.section}/${route.id ?? ""}`;
  const [meta, setMeta] = useState<{ key: string; meta: PageMeta }>();
  const label = sectionLabel(route.section);
  const fallback: PageMeta = {
    title: route.id ?? (label ? t(label) : t("admin.nav.dashboard")),
    crumbs: route.id && label ? [{ label: t(label), href: link(route.section) }, { label: route.id }] : undefined,
  };
  const current = meta?.key === pageKey ? meta.meta : fallback;
  const crumbs: Crumb[] = current.crumbs ?? [{ label: current.title }];
  useEffect(() => {
    document.title = `${current.title} · ${t("admin.title")}`;
  }, [current.title, t]);

  if (err) {
    return (
      <main className="grid min-h-svh place-items-center bg-background p-8 text-sm">
        <div className="flex w-full max-w-md flex-col gap-3 rounded-xl border bg-card p-5 shadow-panel">
          <h1 className="m-0 font-heading text-2xl font-semibold tracking-tight">{t("admin.title")}</h1>
          <p className="m-0 rounded-xl bg-danger px-3.5 py-3 text-danger-foreground" role="alert">
            {t(err === "forbidden" ? "admin.no_access" : err === "impersonating" ? "error.impersonating" : "error.server_error")}
          </p>
        </div>
      </main>
    );
  }
  if (!ctx) {
    return (
      <main className="grid min-h-svh place-items-center bg-background p-8 text-sm">
        <Loading />
      </main>
    );
  }
  return (
    <ConsoleContext.Provider value={ctx}>
      <RouteContext.Provider value={route}>
        <PageMetaContext.Provider value={(m) => setMeta({ key: pageKey, meta: m })}>
          <TooltipProvider delayDuration={300}>
            <ToastProvider>
              <ReauthProvider>
                <Shell route={route} crumbs={crumbs} stats={stats}>
                  <View section={route.section} id={route.id} />
                </Shell>
              </ReauthProvider>
            </ToastProvider>
          </TooltipProvider>
        </PageMetaContext.Provider>
      </RouteContext.Provider>
    </ConsoleContext.Provider>
  );
}

function View({ section, id }: { section: string; id?: string }): ReactNode {
  switch (section) {
    case "dashboard":
      return <Dashboard />;
    case "users":
      return id ? <UserDetail key={id} id={id} /> : <Users />;
    case "groups":
      return id ? <GroupDetail key={id} name={id} /> : <Groups />;
    case "organizations":
      return id ? <OrgDetail key={id} id={id} /> : <Orgs />;
    case "grants":
      return <Grants />;
    case "clients":
      return id ? <ClientEditor key={id} id={id} /> : <Clients />;
    case "resources":
      return id ? <ResourceEditor key={id} id={id} /> : <Resources />;
    case "roles":
      return id ? <RoleEditor key={id} id={id} /> : <Roles />;
    case "webhooks":
      return <Webhooks id={id} />;
    case "saml":
      return <Saml key={id ?? ""} id={id} />;
    case "directories":
      return <Directories />;
    case "audit":
      return <Audit />;
    case "settings":
      return <Settings />;
    case "features":
      return <Features />;
    default:
      return <NotFound />;
  }
}

function NotFound() {
  const { t } = useUI();
  return <EmptyState title={t("error.not_found")} action={<a href={link("dashboard")}>{t("admin.nav.dashboard")}</a>} />;
}
