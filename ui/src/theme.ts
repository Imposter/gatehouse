import { basePath } from "./api";

export interface Theme {
  id: string;
  name: string;
  logo: string;
  logo_dark: string;
  favicon: string;
  stylesheet: string;
  /** Message overrides in every language. */
  strings: Record<string, string>;
  /** Message overrides for one language each, by locale. */
  locale_strings?: Record<string, Record<string, string>>;
}

const loaded = new Map<string, Promise<Theme>>();

/** Loads a theme: its stylesheet (CSS variables + extra CSS), favicon, and strings. */
export function loadTheme(name: string): Promise<Theme> {
  const safe = /^[a-z0-9][a-z0-9_-]*$/.test(name) ? name : "default";
  let p = loaded.get(safe);
  if (!p) {
    p = fetch(`${basePath}/theme/${safe}/theme.json`, { credentials: "same-origin" })
      .then((r) => {
        if (!r.ok) throw new Error("theme");
        return r.json() as Promise<Theme>;
      })
      .then((t) => {
        apply(t);
        return t;
      });
    loaded.set(safe, p);
  }
  return p;
}

function apply(t: Theme) {
  const head = document.head;
  let link = head.querySelector<HTMLLinkElement>("link[data-gh-theme]");
  if (!link) {
    link = document.createElement("link");
    link.rel = "stylesheet";
    link.dataset.ghTheme = "";
    head.appendChild(link);
  }
  // Colour transitions wait until the theme has painted, so a load doesn't animate from the
  // fallback colours to the theme's.
  const root = document.documentElement;
  if (link.getAttribute("href") !== t.stylesheet) {
    delete root.dataset.ghReady;
    link.onload = () => requestAnimationFrame(() => requestAnimationFrame(() => (root.dataset.ghReady = "")));
    link.href = t.stylesheet;
  }
  if (t.favicon) {
    let icon = head.querySelector<HTMLLinkElement>("link[rel=icon]");
    if (!icon) {
      icon = document.createElement("link");
      icon.rel = "icon";
      head.appendChild(icon);
    }
    icon.href = t.favicon;
  }
  document.documentElement.dataset.theme = t.id;
}
