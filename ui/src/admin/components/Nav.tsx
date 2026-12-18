import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { useUI } from "../../App";
import { link } from "../route";
import { Icon } from "./Icon";

// In-page navigation: Tabs (in the URL), SectionNav (sections of one long form), Menu (an
// Actions dropdown) and SidePanel (an aside beside a list).

export interface TabItem {
  /** The tab's URL segment; the first tab is the default and has none. */
  id: string;
  label: string;
  /** A number after the label (sessions, grants). */
  count?: number;
  hidden?: boolean;
}

/**
 * A detail page's tabs, as links: base is the page's route parts (["users", id]), so a tab
 * is link(...base, tab.id) ("#/users/u1/security") and Back works. current is the route's tab
 * (useRoute().tab), undefined for the first. A nav with aria-current, not role=tablist,
 * because each tab is a page of its own.
 */
export function Tabs({ label, tabs, current, base }: { label: string; tabs: TabItem[]; current?: string; base: string[] }) {
  const shown = tabs.filter((t) => !t.hidden);
  const active = current && shown.some((t) => t.id === current) ? current : shown[0]?.id;
  return (
    <nav className="gh-admin-tabs" aria-label={label}>
      {shown.map((tab, i) => (
        <a key={tab.id} href={i === 0 ? link(...base) : link(...base, tab.id)} aria-current={tab.id === active ? "page" : undefined}>
          {tab.label}
          {tab.count !== undefined && <span className="gh-admin-tabs-count">{tab.count}</span>}
        </a>
      ))}
    </nav>
  );
}

/** The current tab's id for a list of tabs: the route's, if it names one of them, else the first. */
export function activeTab(tabs: TabItem[], current?: string): string | undefined {
  const shown = tabs.filter((t) => !t.hidden);
  return current && shown.some((t) => t.id === current) ? current : shown[0]?.id;
}

export interface SectionItem {
  /** The section element's id. */
  id: string;
  label: string;
  /** Problems in the section, shown as a count. */
  errors?: number;
}

/**
 * The list of a long form's sections, beside it (the client editor). Choosing one scrolls
 * to the element with that id and focuses its heading; the one in view is marked current.
 * Buttons rather than "#id" links, because the hash holds the route.
 */
export function SectionNav({ label, sections }: { label: string; sections: SectionItem[] }) {
  const { t } = useUI();
  const [current, setCurrent] = useState(sections[0]?.id);
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver(
      (entries) => {
        const top = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
        if (top) setCurrent(top.target.id);
      },
      { rootMargin: "-10% 0px -70% 0px" },
    );
    sections.forEach((s) => {
      const el = document.getElementById(s.id);
      if (el) io.observe(el);
    });
    return () => io.disconnect();
  }, [sections.map((s) => s.id).join(" ")]);
  const go = (id: string) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    const h = el.querySelector<HTMLElement>("h2, h3") ?? el;
    if (!h.hasAttribute("tabindex")) h.setAttribute("tabindex", "-1");
    h.focus({ preventScroll: true });
    setCurrent(id);
  };
  return (
    <nav className="gh-admin-sectionnav" aria-label={label}>
      {sections.map((s) => (
        <button key={s.id} type="button" aria-current={current === s.id ? "true" : undefined} onClick={() => go(s.id)}>
          <span className="gh-admin-grow">{s.label}</span>
          {!!s.errors && (
            <span className="gh-admin-sectionnav-errors" aria-label={t("admin.sections.errors", { n: String(s.errors) })}>
              {s.errors}
            </span>
          )}
        </button>
      ))}
    </nav>
  );
}

export type MenuEntry =
  | {
      label: string;
      onSelect: () => void;
      /** Muted text at the end: who may, and whether it needs a fresh sign-in. */
      note?: string;
      danger?: boolean;
      disabled?: boolean;
      hidden?: boolean;
    }
  | "separator";

/**
 * An Actions dropdown: a button (aria-haspopup, aria-expanded) and a role=menu list. Arrow
 * keys, Home and End move; Enter or Space chooses; Esc and Tab close and focus returns to
 * the button. Danger items are red and usually open a ConfirmDialog.
 */
export function Menu({ label, items, variant = "secondary" }: { label: string; items: MenuEntry[]; variant?: "secondary" | "primary" }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const shown = items.filter((x) => x === "separator" || !x.hidden);
  const focusItem = (i: number) => {
    const els = Array.from(list.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? []);
    if (!els.length) return;
    els[(i + els.length) % els.length].focus();
  };
  const current = () => {
    const els = Array.from(list.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? []);
    return els.indexOf(document.activeElement as HTMLButtonElement);
  };
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => {
      if (!list.current?.contains(e.target as Node) && !button.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", away);
    return () => document.removeEventListener("mousedown", away);
  }, [open]);
  const openAt = (i: number) => {
    setOpen(true);
    requestAnimationFrame(() => focusItem(i));
  };
  const close = (refocus = true) => {
    setOpen(false);
    if (refocus) button.current?.focus();
  };
  const onListKey = (e: KeyboardEvent) => {
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        focusItem(current() + 1);
        break;
      case "ArrowUp":
        e.preventDefault();
        focusItem(current() - 1);
        break;
      case "Home":
        e.preventDefault();
        focusItem(0);
        break;
      case "End":
        e.preventDefault();
        focusItem(-1);
        break;
      case "Escape":
        e.preventDefault();
        close();
        break;
      case "Tab":
        close(false);
        break;
    }
  };
  return (
    <div className="gh-admin-menu">
      <button
        ref={button}
        type="button"
        className={variant === "primary" ? "gh-button gh-button-primary" : "gh-button"}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => (open ? close() : openAt(0))}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") {
            e.preventDefault();
            openAt(0);
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            openAt(-1);
          }
        }}
      >
        {label}
        <Icon name="chevronDown" size={16} />
      </button>
      {open && (
        <div ref={list} id={id} role="menu" aria-label={label} className="gh-admin-menu-list" onKeyDown={onListKey}>
          {shown.map((x, i) =>
            x === "separator" ? (
              <div key={i} role="separator" className="gh-admin-menu-sep" />
            ) : (
              <button
                key={i}
                type="button"
                role="menuitem"
                tabIndex={-1}
                disabled={x.disabled}
                className={x.danger ? "gh-admin-menu-item gh-admin-menu-danger" : "gh-admin-menu-item"}
                onClick={() => {
                  close();
                  x.onSelect();
                }}
              >
                <span className="gh-admin-grow">{x.label}</span>
                {x.note && <span className="gh-admin-menu-note">{x.note}</span>}
              </button>
            ),
          )}
        </div>
      )}
    </div>
  );
}

/** An aside beside a list (an audit event, an invite form), with a heading and Close (Esc too). */
export function SidePanel({ title, onClose, children, id }: { title: ReactNode; onClose: () => void; children: ReactNode; id?: string }) {
  const { t } = useUI();
  const auto = useId();
  const hid = (id ?? auto) + "-h";
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    ref.current?.querySelector<HTMLElement>("h2")?.focus();
  }, []);
  return (
    <aside
      ref={ref}
      id={id}
      className="gh-admin-sidepanel"
      aria-labelledby={hid}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          onClose();
        }
      }}
    >
      <div className="gh-admin-sidepanel-head">
        <h2 id={hid} tabIndex={-1}>
          {title}
        </h2>
        <span className="gh-admin-grow" />
        <button type="button" className="gh-admin-iconbutton" aria-label={t("admin.side.close")} onClick={onClose}>
          <Icon name="close" size={16} />
        </button>
      </div>
      <div className="gh-admin-sidepanel-body">{children}</div>
    </aside>
  );
}

/** A list with an optional SidePanel beside it (under it at narrow widths). */
export function Split({ children, side }: { children: ReactNode; side?: ReactNode }) {
  return (
    <div className={side ? "gh-admin-split gh-admin-split-open" : "gh-admin-split"}>
      <div className="gh-admin-split-main">{children}</div>
      {side}
    </div>
  );
}
