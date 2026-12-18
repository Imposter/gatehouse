import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";
import { link } from "../route";
import { formatNumber } from "../format";
import { buttonClass, IconButton } from "./basics";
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
 * A detail page's tabs, as links styled like shadcn's line Tabs: base is the page's route
 * parts (["users", id]), so a tab is link(...base, tab.id) ("#/users/u1/security") and Back
 * works. current is the route's tab (useRoute().tab), undefined for the first. A nav with
 * aria-current, not role=tablist, because each tab is a page of its own.
 */
export function Tabs({ label, tabs, current, base }: { label: string; tabs: TabItem[]; current?: string; base: string[] }) {
  const { locale } = useUI();
  const shown = tabs.filter((t) => !t.hidden);
  const active = activeTab(tabs, current);
  return (
    <nav className="flex gap-1 overflow-x-auto border-b [scrollbar-width:none]" aria-label={label}>
      {shown.map((tab, i) => (
        <a
          key={tab.id}
          href={i === 0 ? link(...base) : link(...base, tab.id)}
          aria-current={tab.id === active ? "page" : undefined}
          className={cn(
            "relative -mb-px inline-flex h-10 items-center gap-1.5 border-b-2 border-transparent px-3 text-sm font-medium whitespace-nowrap text-muted-foreground no-underline transition-colors outline-none hover:text-foreground hover:no-underline focus-visible:rounded-md focus-visible:ring-[3px] focus-visible:ring-ring/50",
            "aria-[current=page]:border-primary aria-[current=page]:font-semibold aria-[current=page]:text-foreground",
          )}
        >
          {tab.label}
          {tab.count !== undefined && <span className="rounded-full bg-neutral px-1.5 text-xs font-medium text-neutral-foreground tabular-nums">{formatNumber(tab.count, locale)}</span>}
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
    <nav
      className="gh-admin-sectionnav flex gap-px self-start overflow-x-auto max-md:flex-row md:sticky md:top-18 md:flex-col"
      aria-label={label}
    >
      {sections.map((s) => (
        <button
          key={s.id}
          type="button"
          aria-current={current === s.id ? "true" : undefined}
          onClick={() => go(s.id)}
          className={cn(
            "flex min-h-9 shrink-0 items-center gap-2 rounded-e-md border-s-2 border-transparent px-3 text-start text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors outline-none hover:bg-muted hover:text-foreground focus-visible:ring-[3px] focus-visible:ring-ring/50",
            "aria-[current=true]:border-primary aria-[current=true]:bg-bg-accent aria-[current=true]:text-primary",
          )}
        >
          <span className="min-w-0 flex-1">{s.label}</span>
          {!!s.errors && (
            <span className="min-w-5 rounded-full bg-danger px-1.5 text-center text-xs text-danger-foreground" aria-label={t("admin.sections.errors", { n: String(s.errors) })}>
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
 * An Actions dropdown (shadcn's DropdownMenu on Radix): a button (aria-haspopup,
 * aria-expanded) and a role=menu list. Arrow keys, Home and End move; Enter or Space
 * chooses; Esc closes and focus returns to the button. Danger items are red and usually
 * open a ConfirmDialog.
 */
export function Menu({ label, items, variant = "secondary" }: { label: string; items: MenuEntry[]; variant?: "secondary" | "primary" }) {
  const shown = items.filter((x) => x === "separator" || !x.hidden);
  // The choice runs once the menu has closed and focus is back on its button, so a dialog it
  // opens returns focus there. No separator first, last or twice in a row once hidden items are gone.
  const tidy = shown.filter((x, i) => x !== "separator" || (i > 0 && i < shown.length - 1 && shown[i - 1] !== "separator"));
  const trigger = useRef<HTMLButtonElement>(null);
  const pending = useRef<(() => void) | null>(null);
  return (
    <DropdownMenu>
      <DropdownMenuTrigger ref={trigger} className={buttonClass(variant)}>
        {label}
        <Icon name="chevronDown" />
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="end"
        className="min-w-68 rounded-lg p-1.5 shadow-dialog"
        aria-label={label}
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          trigger.current?.focus();
          const run = pending.current;
          pending.current = null;
          run?.();
        }}
      >
        {tidy.map((x, i) =>
          x === "separator" ? (
            <DropdownMenuSeparator key={i} />
          ) : (
            <DropdownMenuItem key={i} variant={x.danger ? "destructive" : "default"} disabled={x.disabled} onSelect={() => (pending.current = x.onSelect)} className="min-h-9 gap-3 px-2.5 font-medium">
              <span className="min-w-0 flex-1">{x.label}</span>
              {x.note && <span className="text-xs font-normal whitespace-nowrap text-muted-foreground">{x.note}</span>}
            </DropdownMenuItem>
          ),
        )}
      </DropdownMenuContent>
    </DropdownMenu>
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
      className="min-w-0 overflow-y-auto rounded-xl border bg-card shadow-panel md:sticky md:top-18 md:max-h-[calc(100svh-6rem)]"
      aria-labelledby={hid}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          onClose();
        }
      }}
    >
      <div className="flex items-center gap-2 ps-4 pe-2 pt-3 pb-2">
        <h2 id={hid} tabIndex={-1} className="m-0 min-w-0 flex-1 font-heading text-[0.9375rem] font-semibold break-words text-foreground outline-none">
          {title}
        </h2>
        <IconButton icon="close" label={t("admin.side.close")} small onClick={onClose} />
      </div>
      <div className="flex flex-col gap-3.5 px-4 pb-4">{children}</div>
    </aside>
  );
}

/** A list with an optional SidePanel beside it (under it at narrow widths). */
export function Split({ children, side }: { children: ReactNode; side?: ReactNode }) {
  return (
    <div className={cn("grid grid-cols-1 items-start gap-5", side && "lg:grid-cols-[minmax(0,1fr)_minmax(18rem,22.5rem)]")}>
      <div className="flex min-w-0 flex-col gap-4">{children}</div>
      {side}
    </div>
  );
}
