import { useEffect, useId, useRef, useState, type ReactNode, type RefObject } from "react";
import { useUI } from "../App";
import { api as uiApi, ApiError, go, type Redirect } from "../api";
import type { Dashboard, Level } from "./adminApi";
import { useConsole, type Crumb } from "./context";
import { Avatar, Icon, type IconName } from "./components";
import { link, type Route } from "./route";
import { moveActive, rank, type SearchItem, type SearchKind } from "./searchRank";

// The console's shell: the sidebar (brand, realm, grouped navigation, the signed-in user),
// the top bar (breadcrumbs, search, links), and at phone width the sidebar as a drawer.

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
    ],
  },
];

/** The message id of a section's name ("admin.nav.users"), for titles and breadcrumbs. */
export function sectionLabel(section: string): string | undefined {
  for (const g of navGroups) for (const it of g.items) if (it.section === section) return it.label;
  return undefined;
}

/** Below this width the sidebar is a drawer (matches the CSS breakpoint). */
const phoneQuery = "(max-width: 48rem)";

export function Shell({ route, crumbs, stats, children }: { route: Route; crumbs: Crumb[]; stats?: Dashboard; children: ReactNode }) {
  const { t } = useUI();
  const [drawer, setDrawer] = useState(false);
  const [phone, setPhone] = useState(() => window.matchMedia(phoneQuery).matches);
  const menuButton = useRef<HTMLButtonElement>(null);
  const sidebar = useRef<HTMLElement>(null);
  const main = useRef<HTMLElement>(null);
  useEffect(() => {
    const mq = window.matchMedia(phoneQuery);
    const on = () => setPhone(mq.matches);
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
    setDrawer(false);
    main.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [path]);
  useEffect(() => {
    if (!drawer) return;
    sidebar.current?.querySelector<HTMLElement>("a, button")?.focus();
    const esc = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setDrawer(false);
        menuButton.current?.focus();
      }
    };
    document.addEventListener("keydown", esc);
    return () => document.removeEventListener("keydown", esc);
  }, [drawer]);
  const open = phone && drawer;
  return (
    <div className={open ? "gh-admin gh-admin-drawer-open" : "gh-admin"}>
      <button type="button" className="gh-admin-skip" onClick={() => main.current?.focus()}>
        {t("admin.shell.skip")}
      </button>
      <Sidebar ref_={sidebar} route={route} stats={stats} drawer={phone} open={open} onClose={() => setDrawer(false)} />
      {open && <div className="gh-admin-scrim" onClick={() => setDrawer(false)} />}
      <div className="gh-admin-column" inert={open || undefined}>
        <Topbar crumbs={crumbs} onMenu={() => setDrawer(true)} menuRef={menuButton} drawerOpen={open} />
        <main ref={main} id="gh-admin-main" className="gh-admin-main" tabIndex={-1}>
          {children}
        </main>
      </div>
    </div>
  );
}

// The Gatehouse mark, as in the default theme's logo.svg: a tile with the gatehouse cut out of it,
// drawn in the theme's primary colours for a theme that has no logo of its own.
function BrandMark() {
  return (
    <svg className="gh-admin-brand-mark" viewBox="0 0 40 40" aria-hidden="true" focusable="false">
      <rect className="gh-admin-brand-mark-tile" width="40" height="40" rx="9" />
      <path
        className="gh-admin-brand-mark-glyph"
        d="M9 29V11h2.6v2.2h2.2V11h2.6v6h7.2v-6h2.6v2.2h2.2V11H31v18zM17.4 29v-5.2a2.6 2.6 0 0 1 5.2 0V29z"
        fillRule="evenodd"
      />
    </svg>
  );
}

function Brand({ compact }: { compact?: boolean }) {
  const { t, theme } = useUI();
  return (
    <a className={compact ? "gh-admin-brand gh-admin-brand-compact" : "gh-admin-brand"} href={link("dashboard")}>
      {theme?.logo ? (
        // The realm theme's own logo, as on the sign-in pages; the name beside it says what it is.
        <picture className="gh-admin-brand-logo">
          {theme.logo_dark && <source srcSet={theme.logo_dark} media="(prefers-color-scheme: dark)" />}
          <img src={theme.logo} alt="" />
        </picture>
      ) : (
        <BrandMark />
      )}
      <span className="gh-admin-brand-text">
        <span className="gh-admin-brand-name">{t("app.name")}</span>
        {!compact && <span className="gh-admin-brand-sub">{t("admin.title")}</span>}
      </span>
    </a>
  );
}

function Sidebar({
  ref_,
  route,
  stats,
  drawer,
  open,
  onClose,
}: {
  ref_: RefObject<HTMLElement | null>;
  route: Route;
  stats?: Dashboard;
  drawer: boolean;
  open: boolean;
  onClose: () => void;
}) {
  const { t, locale } = useUI();
  const { session, can } = useConsole();
  const [signOutErr, setSignOutErr] = useState(false);
  const num = new Intl.NumberFormat(locale);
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
    <aside
      ref={ref_}
      id="gh-admin-sidebar"
      className={drawer ? (open ? "gh-admin-sidebar gh-admin-sidebar-drawer gh-admin-sidebar-open" : "gh-admin-sidebar gh-admin-sidebar-drawer") : "gh-admin-sidebar"}
      aria-label={drawer ? t("admin.shell.navigation") : undefined}
      aria-modal={open || undefined}
      role={open ? "dialog" : undefined}
    >
      <div className="gh-admin-sidebar-top">
        <Brand />
        {drawer && (
          <button type="button" className="gh-admin-iconbutton" aria-label={t("admin.shell.close_nav")} onClick={onClose}>
            <Icon name="close" />
          </button>
        )}
      </div>
      <div className="gh-admin-realm">
        <span className="gh-admin-realm-label">{t("admin.shell.realm")}</span>
        <strong>{session.realm || session.issuer}</strong>
      </div>
      <nav className="gh-admin-nav" aria-label={t("admin.title")}>
        {navGroups.map((g, gi) => {
          const items = g.items.filter((it) => can(it.level));
          if (!items.length) return null;
          const hid = `gh-admin-nav-${gi}`;
          return (
            <div key={gi} className="gh-admin-nav-group" role="group" aria-labelledby={g.label ? hid : undefined}>
              {g.label && (
                <p id={hid} className="gh-admin-nav-label">
                  {t(g.label)}
                </p>
              )}
              {items.map((it) => {
                const n = stats && it.count?.(stats);
                return (
                  <a key={it.section} href={link(it.section)} aria-current={route.section === it.section ? "page" : undefined}>
                    <Icon name={it.icon} />
                    <span className="gh-admin-grow">{t(it.label)}</span>
                    {n !== undefined && <span className="gh-admin-nav-count">{num.format(n)}</span>}
                  </a>
                );
              })}
            </div>
          );
        })}
      </nav>
      <div className="gh-admin-me">
        <Avatar name={who} size="s" />
        <span className="gh-admin-me-text">
          <span className="gh-admin-me-name" title={session.user.email || who}>
            {session.user.email || who}
          </span>
          <span className="gh-admin-me-level">{t(`admin.level.${session.level}`)}</span>
        </span>
        <span className="gh-admin-grow" />
        <button type="button" className="gh-admin-iconbutton" aria-label={t("admin.shell.sign_out")} title={t("admin.shell.sign_out")} onClick={signOut}>
          <Icon name="signOut" />
        </button>
      </div>
      {signOutErr && (
        <p className="gh-admin-field-error" role="alert">
          {t("error.server_error")}
        </p>
      )}
    </aside>
  );
}

function Topbar({ crumbs, onMenu, menuRef, drawerOpen }: { crumbs: Crumb[]; onMenu: () => void; menuRef: RefObject<HTMLButtonElement | null>; drawerOpen: boolean }) {
  const { t } = useUI();
  const { session } = useConsole();
  const [searchOpen, setSearchOpen] = useState(false);
  return (
    <header className={searchOpen ? "gh-admin-topbar gh-admin-topbar-searching" : "gh-admin-topbar"}>
      <button
        ref={menuRef}
        type="button"
        className="gh-admin-iconbutton gh-admin-iconbutton-boxed gh-admin-phone-only"
        aria-label={t("admin.shell.open_nav")}
        aria-expanded={drawerOpen}
        aria-controls="gh-admin-sidebar"
        onClick={onMenu}
      >
        <Icon name="menu" size={20} />
      </button>
      <span className="gh-admin-phone-only">
        <Brand compact />
      </span>
      <nav className="gh-admin-crumbs" aria-label={t("admin.shell.breadcrumb")}>
        <ol>
          {crumbs.map((c, i) =>
            i < crumbs.length - 1 && c.href ? (
              <li key={i}>
                <a href={c.href}>{c.label}</a>
              </li>
            ) : (
              <li key={i} aria-current={i === crumbs.length - 1 ? "page" : undefined}>
                {c.label}
              </li>
            ),
          )}
        </ol>
      </nav>
      <span className="gh-admin-grow" />
      <GlobalSearch open={searchOpen} onOpenChange={setSearchOpen} />
      <button
        type="button"
        className="gh-admin-iconbutton gh-admin-iconbutton-boxed gh-admin-phone-only"
        aria-label={t("admin.search.open")}
        aria-expanded={searchOpen}
        onClick={() => setSearchOpen(!searchOpen)}
      >
        <Icon name={searchOpen ? "close" : "search"} size={20} />
      </button>
      <a className="gh-admin-toplink" href="https://github.com/Imposter/gatehouse/blob/main/docs/admin.md" target="_blank" rel="noreferrer">
        {t("admin.shell.docs")}
      </a>
      <a className="gh-admin-toplink" href={session.account_url}>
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
  // "/" focuses the search from anywhere but a text field.
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
      const el = e.target as HTMLElement;
      if (el.closest("input, textarea, select, [contenteditable=true], dialog")) return;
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
      className={open ? "gh-admin-search gh-admin-search-open" : "gh-admin-search"}
      onSubmit={(e) => {
        e.preventDefault();
        const r = ordered[active] ?? ordered[0];
        if (r) choose(r);
      }}
    >
      <label htmlFor={id} className="gh-admin-sr">
        {t("admin.search.label")}
      </label>
      <Icon name="search" size={16} className="gh-admin-search-icon" />
      <input
        ref={input}
        id={id}
        type="search"
        className="gh-admin-search-input"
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
      <kbd className="gh-admin-search-kbd" aria-hidden="true">
        /
      </kbd>
      {show && (
        <div id={id + "-list"} role="listbox" aria-label={t("admin.search.results")} className="gh-admin-search-results">
          {ordered.length === 0 ? (
            <p className="gh-admin-search-empty" role="presentation">
              {busy ? t("admin.search.searching") : t("admin.search.none")}
            </p>
          ) : (
            kinds.map((k) => {
              const rs = ordered.filter((r) => r.kind === k);
              if (!rs.length) return null;
              return (
                <div key={k} role="group" aria-label={t(`admin.search.kind.${k}`)}>
                  <p className="gh-admin-search-kind" role="presentation">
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
                        className="gh-admin-search-option"
                        onMouseDown={(e) => e.preventDefault()}
                        onMouseEnter={() => setActive(i)}
                        onClick={() => choose(r)}
                      >
                        <span className="gh-admin-search-label">{r.label}</span>
                        {r.detail && <span className="gh-admin-search-detail">{r.detail}</span>}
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
