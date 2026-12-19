import { Fragment, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { api as uiApi, ApiError, go, type Redirect } from "../api";
import { Breadcrumb, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from "@/components/ui/breadcrumb";
import { DropdownMenu, DropdownMenuContent, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Kbd } from "@/components/ui/kbd";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { cn } from "@/lib/utils";
import type { Dashboard, Level } from "./adminApi";
import { useConsole, type Crumb } from "./context";
import { Avatar, BrandMark, Icon, IconButton, type IconName } from "./components";
import { formatNumber } from "./format";
import { link, type Route } from "./route";
import { moveActive, rank, type SearchItem, type SearchKind } from "./searchRank";

// The console's shell: the sidebar (brand, realm, grouped navigation, the signed-in user),
// the top bar (breadcrumbs, search, links), and at phone width the sidebar in a drawer
// (shadcn's Sheet). The sidebar is a full-height column, so its background runs the whole
// page however long; its contents stick to the viewport.

interface NavItem {
  section: string;
  label: string;
  icon: IconName;
  level: Level;
  count?: (d: Dashboard) => number;
}

/** The navigation, by group. Each section is a route ("#/<section>"). */
export const navGroups: { label?: string; items: NavItem[] }[] = [
  { items: [{ section: "dashboard", label: "admin.nav.dashboard", icon: "dashboard", level: "viewer" }] },
  {
    label: "admin.nav.group.people",
    items: [
      { section: "users", label: "admin.nav.users", icon: "users", level: "viewer", count: (d) => d.counts.users },
      { section: "groups", label: "admin.nav.groups", icon: "groups", level: "viewer", count: (d) => d.counts.groups },
      { section: "organizations", label: "admin.nav.organizations", icon: "organizations", level: "viewer", count: (d) => d.counts.organizations },
      { section: "grants", label: "admin.nav.grants", icon: "grants", level: "viewer" },
    ],
  },
  {
    label: "admin.nav.group.applications",
    items: [
      { section: "clients", label: "admin.nav.clients", icon: "clients", level: "viewer", count: (d) => d.clients },
      { section: "resources", label: "admin.nav.resources", icon: "resources", level: "viewer", count: (d) => d.resources },
      { section: "roles", label: "admin.nav.roles", icon: "roles", level: "viewer", count: (d) => d.roles },
      { section: "saml", label: "admin.nav.saml", icon: "saml", level: "viewer" },
    ],
  },
  {
    label: "admin.nav.group.integrations",
    items: [
      { section: "directories", label: "admin.nav.directories", icon: "directories", level: "viewer" },
      { section: "webhooks", label: "admin.nav.webhooks", icon: "webhooks", level: "viewer" },
    ],
  },
  {
    label: "admin.nav.group.monitoring",
    items: [
      { section: "audit", label: "admin.nav.audit", icon: "audit", level: "viewer" },
      { section: "settings", label: "admin.nav.settings", icon: "settings", level: "viewer" },
      { section: "features", label: "admin.nav.features", icon: "features", level: "viewer" },
    ],
  },
];

/** The message id of a section's name ("admin.nav.users"), for titles and breadcrumbs. */
export function sectionLabel(section: string): string | undefined {
  for (const g of navGroups) for (const it of g.items) if (it.section === section) return it.label;
  return undefined;
}

/** Below this width the sidebar is a drawer (Tailwind's md breakpoint, 48rem). */
const phoneQuery = "(width < 48rem)";

export function Shell({ route, crumbs, stats, children }: { route: Route; crumbs: Crumb[]; stats?: Dashboard; children: ReactNode }) {
  const { t } = useUI();
  const [drawer, setDrawer] = useState(false);
  const main = useRef<HTMLElement>(null);
  const navigated = useRef(false);
  // Back at desktop width, the drawer has nothing to hold.
  useEffect(() => {
    const mq = window.matchMedia(phoneQuery);
    const on = () => !mq.matches && setDrawer(false);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  // A navigation closes the drawer and moves focus to the new page.
  const path = `${route.section}/${route.id ?? ""}/${route.tab ?? ""}`;
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    navigated.current = drawer;
    setDrawer(false);
    main.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [path]);
  const rtl = document.documentElement.dir === "rtl";
  return (
    <div className="gh-admin flex min-h-svh bg-background text-sm text-foreground">
      <button
        type="button"
        className="fixed start-3 top-3 z-[100] -translate-y-[200%] rounded-md border border-primary bg-card px-4 py-2 font-semibold text-primary focus:translate-y-0 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
        onClick={() => main.current?.focus()}
      >
        {t("admin.shell.skip")}
      </button>
      {/* The column stretches with the page; its contents stick to the viewport. */}
      <aside className="hidden w-62 shrink-0 border-e bg-card md:block">
        <div className="sticky top-0 flex h-svh flex-col overflow-y-auto">
          <SidebarContent route={route} stats={stats} />
        </div>
      </aside>
      <Sheet open={drawer} onOpenChange={setDrawer}>
        <SheetContent
          id="gh-admin-sidebar"
          side={rtl ? "right" : "left"}
          showCloseButton={false}
          className="w-[min(18rem,85vw)] gap-0 overflow-y-auto bg-card p-0 sm:max-w-none"
          onCloseAutoFocus={(e) => {
            // After choosing a page, focus is on the page; otherwise back on the menu button.
            if (navigated.current) {
              e.preventDefault();
              navigated.current = false;
            }
          }}
        >
          <SheetTitle className="sr-only">{t("admin.shell.navigation")}</SheetTitle>
          <SheetDescription className="sr-only">{t("admin.title")}</SheetDescription>
          <SidebarContent route={route} stats={stats} onClose={() => setDrawer(false)} />
        </SheetContent>
      </Sheet>
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar crumbs={crumbs} onMenu={() => setDrawer(true)} drawerOpen={drawer} />
        <main
          ref={main}
          id="gh-admin-main"
          tabIndex={-1}
          className="gh-admin-main flex w-full max-w-[77.5rem] flex-col gap-6 px-7 pt-7 pb-14 outline-none max-md:gap-4 max-md:px-4 max-md:pt-4.5 max-md:pb-12"
        >
          {children}
        </main>
      </div>
    </div>
  );
}

function Brand({ compact }: { compact?: boolean }) {
  const { t, theme } = useUI();
  return (
    <a
      className="flex min-w-0 items-center gap-2.5 rounded-md p-1 text-foreground no-underline outline-none hover:no-underline focus-visible:ring-[3px] focus-visible:ring-ring/50"
      href={link("dashboard")}
    >
      {theme?.logo ? (
        // The realm theme's own logo, as on the sign-in pages; the name beside it says what it is.
        <picture className="inline-flex shrink-0">
          {theme.logo_dark && <source srcSet={theme.logo_dark} media="(prefers-color-scheme: dark)" />}
          <img src={theme.logo} alt="" className={cn("block w-auto max-w-32", compact ? "h-7" : "h-8")} />
        </picture>
      ) : (
        <BrandMark className={compact ? "size-7" : "size-8"} />
      )}
      <span className="flex min-w-0 flex-col leading-tight">
        <span className="truncate font-brand text-[1.0625rem] font-semibold tracking-[0.01em]">{t("app.name")}</span>
        {!compact && <span className="truncate text-xs text-muted-foreground">{t("admin.title")}</span>}
      </span>
    </a>
  );
}

/** The realm this console manages, and the server's other realms: each has its own console, and its own sign-in. */
function RealmSwitcher() {
  const { t } = useUI();
  const { session } = useConsole();
  const realm = session.realm || session.issuer;
  const realms = session.realms?.length ? session.realms : [{ id: realm, issuer: session.issuer, console: "" }];
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="flex h-10 w-full min-w-0 items-center gap-2 rounded-md border bg-background px-2.5 text-start outline-none hover:bg-muted focus-visible:ring-[3px] focus-visible:ring-ring/50 data-[state=open]:bg-muted">
        <span className="text-xs text-muted-foreground">{t("admin.shell.realm")}</span>
        <strong className="min-w-0 flex-1 truncate font-semibold">{realm}</strong>
        <Icon name="updown" className="text-muted-foreground" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg p-1.5 shadow-dialog">
        <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">{t("admin.shell.realm")}</DropdownMenuLabel>
        <DropdownMenuRadioGroup
          value={realm}
          onValueChange={(id) => {
            const r = realms.find((x) => x.id === id);
            if (r?.console && id !== realm) window.location.assign(r.console + window.location.hash);
          }}
        >
          {realms.map((r) => (
            <DropdownMenuRadioItem key={r.id} value={r.id} className="items-start py-2">
              <span className="flex min-w-0 flex-col">
                <span className="truncate font-medium">{r.id}</span>
                <span className="truncate font-mono text-xs text-muted-foreground">{r.issuer}</span>
              </span>
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
        {realms.length > 1 && <p className="m-0 px-2 pt-1.5 pb-1 text-xs text-muted-foreground">{t("admin.shell.realm_sign_in")}</p>}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function SidebarContent({ route, stats, onClose }: { route: Route; stats?: Dashboard; onClose?: () => void }) {
  const { t, locale } = useUI();
  const { session, can } = useConsole();
  const [signOutErr, setSignOutErr] = useState(false);
  const who = session.user.name || session.user.email || session.user.id;
  const signOut = async () => {
    try {
      const r = await uiApi.post<Redirect>("/api/v1/account/logout", session.csrf);
      go(r.redirect);
    } catch (e) {
      if (e instanceof ApiError && e.loginUrl) go(e.loginUrl);
      else setSignOutErr(true);
    }
  };
  return (
    <div className="flex min-h-full flex-1 flex-col gap-5 px-3 py-4">
      <div className="flex items-center gap-2">
        <div className="min-w-0 flex-1">
          <Brand />
        </div>
        {onClose && <IconButton icon="close" label={t("admin.shell.close_nav")} onClick={onClose} />}
      </div>
      <RealmSwitcher />
      <nav className="flex flex-1 flex-col gap-4" aria-label={t("admin.title")}>
        {navGroups.map((g, gi) => {
          const items = g.items.filter((it) => can(it.level));
          if (!items.length) return null;
          const hid = `gh-admin-nav-${gi}${onClose ? "-d" : ""}`;
          return (
            <div key={gi} className="flex flex-col gap-px" role="group" aria-labelledby={g.label ? hid : undefined}>
              {g.label && (
                <p id={hid} className="m-0 mb-1 px-2.5 text-[0.6875rem] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
                  {t(g.label)}
                </p>
              )}
              {items.map((it) => {
                const n = stats && it.count?.(stats);
                const current = route.section === it.section;
                return (
                  <a
                    key={it.section}
                    href={link(it.section)}
                    aria-current={current ? "page" : undefined}
                    className={cn(
                      "flex h-9 items-center gap-2.5 rounded-md px-2.5 font-medium text-soft-foreground no-underline transition-colors outline-none hover:bg-muted hover:text-foreground hover:no-underline focus-visible:ring-[3px] focus-visible:ring-ring/50",
                      current && "bg-bg-accent font-semibold text-primary hover:bg-bg-accent hover:text-primary",
                    )}
                  >
                    <Icon name={it.icon} className={current ? "text-primary" : "text-muted-foreground"} />
                    <span className="min-w-0 flex-1 truncate">{t(it.label)}</span>
                    {n !== undefined && <span className={cn("text-xs font-medium tabular-nums", current ? "text-primary" : "text-muted-foreground")}>{formatNumber(n, locale)}</span>}
                  </a>
                );
              })}
            </div>
          );
        })}
      </nav>
      <div className="flex flex-col gap-1 border-t pt-2.5">
        <div className="flex items-center gap-2.5 px-1">
          <Avatar name={who} size="s" />
          <span className="flex min-w-0 flex-1 flex-col leading-tight">
            <span className="truncate text-[0.8125rem] font-semibold" title={session.user.email || who}>
              {session.user.email || who}
            </span>
            <span className="text-xs text-muted-foreground">{t(`admin.level.${session.level}`)}</span>
          </span>
          <IconButton icon="signOut" label={t("admin.shell.sign_out")} onClick={signOut} />
        </div>
        {signOutErr && (
          <p className="m-0 px-1 text-[0.8125rem] text-destructive" role="alert">
            {t("error.server_error")}
          </p>
        )}
      </div>
    </div>
  );
}

function Topbar({ crumbs, onMenu, drawerOpen }: { crumbs: Crumb[]; onMenu: () => void; drawerOpen: boolean }) {
  const { t } = useUI();
  const { session } = useConsole();
  const [searchOpen, setSearchOpen] = useState(false);
  const linkClass =
    "rounded-sm text-[0.8125rem] font-medium whitespace-nowrap text-soft-foreground no-underline outline-none hover:text-foreground hover:no-underline focus-visible:ring-[3px] focus-visible:ring-ring/50";
  return (
    <header className={cn("sticky top-0 z-20 flex min-h-14 items-center gap-4 border-b bg-card px-7 py-2 max-md:gap-2.5 max-md:px-3", searchOpen && "max-md:flex-wrap")}>
      <IconButton
        outline
        icon="menu"
        className="md:hidden"
        label={t("admin.shell.open_nav")}
        aria-expanded={drawerOpen}
        aria-controls={drawerOpen ? "gh-admin-sidebar" : undefined}
        onClick={onMenu}
      />
      <span className="min-w-0 md:hidden">
        <Brand compact />
      </span>
      <Breadcrumb aria-label={t("admin.shell.breadcrumb")} className="min-w-0 max-md:hidden">
        <BreadcrumbList className="flex-nowrap text-muted-foreground">
          {crumbs.map((c, i) => {
            const last = i === crumbs.length - 1;
            return (
              <Fragment key={i}>
                {i > 0 && <BreadcrumbSeparator className="text-border-strong rtl:[&>svg]:rotate-180" />}
                <BreadcrumbItem className="min-w-0">
                  {!last && c.href ? (
                    <BreadcrumbLink href={c.href} className="font-normal whitespace-nowrap text-muted-foreground no-underline hover:text-foreground">
                      {c.label}
                    </BreadcrumbLink>
                  ) : (
                    <BreadcrumbPage className={cn("max-w-96 truncate", last ? "font-semibold text-foreground" : "text-muted-foreground")}>{c.label}</BreadcrumbPage>
                  )}
                </BreadcrumbItem>
              </Fragment>
            );
          })}
        </BreadcrumbList>
      </Breadcrumb>
      <span className="min-w-0 flex-1" />
      <GlobalSearch open={searchOpen} onOpenChange={setSearchOpen} />
      <IconButton outline className="md:hidden" icon={searchOpen ? "close" : "search"} label={t("admin.search.open")} aria-expanded={searchOpen} onClick={() => setSearchOpen(!searchOpen)} />
      <a className={cn(linkClass, "max-md:hidden")} href="https://github.com/Imposter/gatehouse/blob/main/docs/admin.md" target="_blank" rel="noreferrer">
        {t("admin.shell.docs")}
      </a>
      <a className={cn(linkClass, "max-md:hidden")} href={session.account_url}>
        {t("admin.your_account")}
      </a>
    </header>
  );
}

const kinds: SearchKind[] = ["user", "client", "group"];

/** The top bar's search over users (the API's search), clients and groups (their lists). "/" focuses it. */
function GlobalSearch({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  const { t } = useUI();
  const { api } = useConsole();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [q, setQ] = useState("");
  const [users, setUsers] = useState<SearchItem[]>([]);
  const [lists, setLists] = useState<SearchItem[]>();
  const [busy, setBusy] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [active, setActive] = useState(-1);
  // "/" focuses the search from anywhere but a text field, a dialog or a menu.
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
      const el = e.target as HTMLElement;
      if (el.closest("input, textarea, select, [contenteditable=true], dialog, [role=dialog], [role=alertdialog], [role=menu]")) return;
      e.preventDefault();
      onOpenChange(true);
      requestAnimationFrame(() => input.current?.focus());
    };
    document.addEventListener("keydown", on);
    return () => document.removeEventListener("keydown", on);
  }, []);
  useEffect(() => {
    if (open) requestAnimationFrame(() => input.current?.focus());
  }, [open]);
  // Going somewhere else closes the results.
  useEffect(() => {
    const on = () => setExpanded(false);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const loadLists = () => {
    if (lists) return;
    setLists([]);
    Promise.all([api.clients().catch(() => ({ clients: [] })), api.groups().catch(() => ({ groups: [] }))]).then(([c, g]) =>
      setLists([
        ...c.clients.map((x): SearchItem => ({ kind: "client", id: x.client_id ?? x.name, label: x.name || x.client_id, detail: x.client_id, href: link("clients", x.client_id ?? x.name) })),
        ...g.groups.map((x): SearchItem => ({ kind: "group", id: x.name, label: x.path || x.name, detail: x.description || undefined, href: link("groups", x.name) })),
      ]),
    );
  };
  useEffect(() => {
    const text = q.trim();
    if (!text) {
      setUsers([]);
      return;
    }
    setBusy(true);
    const h = window.setTimeout(() => {
      api.users(text).then(
        (r) => {
          setUsers(r.users.slice(0, 20).map((u) => ({ kind: "user", id: u.id, label: u.name || u.email || u.id, detail: u.email !== (u.name || u.email) ? u.email : undefined, href: link("users", u.id) })));
          setBusy(false);
        },
        () => {
          setUsers([]);
          setBusy(false);
        },
      );
    }, 200);
    return () => window.clearTimeout(h);
  }, [q]);
  const results = q.trim() ? rank(q, [...users, ...(lists ?? [])], 8) : [];
  const show = expanded && q.trim() !== "";
  const choose = (r: SearchItem) => {
    window.location.hash = r.href;
    setQ("");
    setExpanded(false);
    onOpenChange(false);
    input.current?.blur();
  };
  // Results by kind, in kind order; arrow keys move through them in that order.
  const ordered = kinds.flatMap((k) => results.filter((r) => r.kind === k));
  return (
    <form
      role="search"
      className={cn("relative m-0 flex-[0_1_22.5rem]", open ? "max-md:order-10 max-md:block max-md:flex-[1_0_100%]" : "max-md:hidden")}
      onSubmit={(e) => {
        e.preventDefault();
        const r = ordered[active] ?? ordered[0];
        if (r) choose(r);
      }}
    >
      <label htmlFor={id} className="sr-only">
        {t("admin.search.label")}
      </label>
      <Icon name="search" className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
      <input
        ref={input}
        id={id}
        type="search"
        className="peer h-9 w-full rounded-md border bg-background ps-9 pe-10 text-sm text-foreground shadow-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:bg-input-background focus-visible:ring-[3px] focus-visible:ring-ring/50 max-md:h-11 [&::-webkit-search-cancel-button]:hidden"
        placeholder={t("admin.search.placeholder")}
        value={q}
        autoComplete="off"
        role="combobox"
        aria-expanded={show}
        aria-controls={id + "-list"}
        aria-autocomplete="list"
        aria-activedescendant={show && active >= 0 ? `${id}-opt-${active}` : undefined}
        onFocus={() => {
          loadLists();
          setExpanded(true);
        }}
        onBlur={() => window.setTimeout(() => setExpanded(false), 150)}
        onChange={(e) => {
          setQ(e.target.value);
          setActive(-1);
          setExpanded(true);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            setExpanded(true);
            setActive(moveActive(active, ordered.length, e.key));
          } else if (e.key === "Escape") {
            if (q) setQ("");
            else {
              input.current?.blur();
              onOpenChange(false);
            }
            setExpanded(false);
          }
        }}
      />
      <Kbd aria-hidden="true" className="absolute end-2 top-1/2 -translate-y-1/2 border bg-card peer-focus:hidden">
        /
      </Kbd>
      {show && (
        <div
          id={id + "-list"}
          role="listbox"
          aria-label={t("admin.search.results")}
          className="absolute inset-x-0 top-[calc(100%+0.375rem)] z-30 max-h-96 overflow-y-auto rounded-xl border bg-popover p-1.5 text-popover-foreground shadow-dialog"
        >
          {ordered.length === 0 ? (
            <p className="m-0 p-3 text-muted-foreground" role="presentation">
              {busy ? t("admin.search.searching") : t("admin.search.none")}
            </p>
          ) : (
            kinds.map((k) => {
              const rs = ordered.filter((r) => r.kind === k);
              if (!rs.length) return null;
              return (
                <div key={k} role="group" aria-label={t(`admin.search.kind.${k}`)}>
                  <p className="mx-2 mt-1.5 mb-1 text-[0.6875rem] font-semibold tracking-[0.06em] text-muted-foreground uppercase" role="presentation">
                    {t(`admin.search.kind.${k}`)}
                  </p>
                  {rs.map((r) => {
                    const i = ordered.indexOf(r);
                    return (
                      <div
                        key={r.kind + r.id}
                        id={`${id}-opt-${i}`}
                        role="option"
                        aria-selected={i === active}
                        className="flex min-h-10 cursor-pointer flex-col justify-center rounded-md px-2.5 py-1.5 aria-selected:bg-bg-accent aria-selected:text-primary"
                        onMouseDown={(e) => e.preventDefault()}
                        onMouseEnter={() => setActive(i)}
                        onClick={() => choose(r)}
                      >
                        <span className="truncate font-medium">{r.label}</span>
                        {r.detail && <span className="truncate text-xs text-muted-foreground">{r.detail}</span>}
                      </div>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>
      )}
    </form>
  );
}
