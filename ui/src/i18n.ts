import { api } from "./api";
import { readBoot as read, type Boot } from "./messages";

export type { Boot };

/** The page's language, as Gatehouse wrote it into <html>. */
export const readBoot = (): Boot => read(document.documentElement);

interface Catalog {
  locale: string;
  dir: "ltr" | "rtl";
  messages: Record<string, string>;
}

/** Loads the page's catalog; English needs none (it is built in). */
export async function loadCatalog(b: Boot): Promise<Record<string, string> | undefined> {
  if (b.locale === "en" || !b.catalog) return undefined;
  const r = await fetch(b.catalog, { credentials: "same-origin" });
  if (!r.ok) throw new Error("catalog");
  return ((await r.json()) as Catalog).messages;
}

/** A language's own name ("Deutsch"), for the picker. */
export function languageName(tag: string): string {
  try {
    const n = new Intl.DisplayNames([tag], { type: "language" }).of(tag);
    if (n) return n.charAt(0).toLocaleUpperCase(tag) + n.slice(1);
  } catch {
    /* an engine without the data */
  }
  return tag;
}

/** Remembers the picker's choice (a cookie, set by Gatehouse) and reloads the page in it. */
export async function chooseLocale(locale: string) {
  await api.public("/api/v1/locale", { locale });
  window.location.reload();
}

/** Dates and times in the page's language. */
export function formatter(locale: string) {
  const make = (o: Intl.DateTimeFormatOptions) => {
    try {
      return new Intl.DateTimeFormat(locale, o);
    } catch {
      return new Intl.DateTimeFormat(undefined, o);
    }
  };
  const dateTime = make({ dateStyle: "medium", timeStyle: "short" });
  const date = make({ dateStyle: "medium" });
  const time = make({ timeStyle: "short" });
  const dayTime = make({ month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  const day = make({ month: "short", day: "numeric", year: "numeric" });
  let relative: Intl.RelativeTimeFormat;
  try {
    relative = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
  } catch {
    relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  }
  return {
    /** How long ago, in words ("2 hours ago"); past a month, the date. */
    ago: (unix: number, now = Date.now()) => {
      const s = Math.max(0, now / 1000 - unix);
      if (s < 3600) return relative.format(-Math.floor(s / 60), "minute");
      if (s < 86400) return relative.format(-Math.floor(s / 3600), "hour");
      if (s < 14 * 86400) return relative.format(-Math.floor(s / 86400), "day");
      if (s < 31 * 86400) return relative.format(-Math.floor(s / (7 * 86400)), "week");
      return date.format(new Date(unix * 1000));
    },
    dateTime: (unix: number) => dateTime.format(new Date(unix * 1000)),
    date: (unix: number) => (unix ? date.format(new Date(unix * 1000)) : "—"),
    time: (unix: number) => time.format(new Date(unix * 1000)),
    /** Short, for one line in a list: today the time, this year the day and time, else the date. */
    short: (unix: number, now = new Date()) => {
      if (!unix) return "—";
      const d = new Date(unix * 1000);
      if (d.toDateString() === now.toDateString()) return time.format(d);
      return d.getFullYear() === now.getFullYear() ? dayTime.format(d) : day.format(d);
    },
  };
}
