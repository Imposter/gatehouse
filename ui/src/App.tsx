import { createContext, lazy, Suspense, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { loadTheme, pageTheme, type Theme } from "./theme";
import { makeStrings, type Strings } from "./strings";
import { chooseLocale, formatter, languageName, loadCatalog, readBoot, type Boot } from "./i18n";
import { Login } from "./pages/Login";
import { Consent } from "./pages/Consent";
import { Logout } from "./pages/Logout";
import { LoggedOut } from "./pages/LoggedOut";
import { Account } from "./pages/Account";
import { ErrorPage } from "./pages/ErrorPage";
import { Signup } from "./pages/Signup";
import { Forgot, Reset, Verify } from "./pages/Links";
import { DeviceApprove, DeviceEntry } from "./pages/Device";
import { OrganizationPicker } from "./pages/Organization";
import { EmailLogin } from "./pages/EmailLogin";
import { ActionsPage } from "./pages/Actions";
import { api, ApiError, go, isConsole, type Impersonation, type Interaction, type Redirect, type UIConfig } from "./api";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card as CardBox } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

interface Ctx {
  theme?: Theme;
  t: Strings;
  /** Picks the theme where the page came without one (`npm run dev`); else does nothing. */
  setTheme: (name: string) => void;
  /** The page's language, and dates and times in it. */
  locale: string;
  boot: Boot;
  fmt: ReturnType<typeof formatter>;
}

const boot = readBoot();
const served = pageTheme();

// The console is a large part of the app that people signing in never need: its own file,
// asked for at once on the console's page.
const consoleModule = isConsole ? import("./admin/Console") : undefined;
const Console = lazy(async () => ({ default: (await consoleModule!).Console }));

// The console still uses some of base.css's older rules; they apply only under this mark.
document.documentElement.toggleAttribute("data-gh-console", isConsole);

const ThemeCtx = createContext<Ctx>({ t: makeStrings(), setTheme: () => {}, locale: "en", boot, fmt: formatter("en") });
export const useUI = () => useContext(ThemeCtx);

function page(): string {
  const parts = window.location.pathname.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? "account";
}

export function App() {
  const [theme, setThemeState] = useState<Theme | undefined>(served);
  const [themeName, setTheme] = useState("default");
  // undefined: still loading; null: English, built in.
  const [catalog, setCatalog] = useState<Record<string, string> | null | undefined>(boot.locale === "en" ? null : undefined);
  useEffect(() => {
    if (served) return;
    loadTheme(themeName).then(setThemeState, () => loadTheme("default").then(setThemeState, () => {}));
  }, [themeName]);
  useEffect(() => {
    if (catalog !== undefined) return;
    loadCatalog(boot).then(
      (c) => setCatalog(c ?? null),
      () => setCatalog(null),
    );
  }, []);
  const locale = catalog === null && boot.locale !== "en" ? "en" : boot.locale;
  const t = useMemo(
    () => makeStrings(locale, catalog ?? undefined, theme?.strings, theme?.locale_strings?.[locale]),
    [locale, catalog, theme],
  );
  const fmt = useMemo(() => formatter(locale), [locale]);
  useEffect(() => {
    if (!isConsole) document.title = t("app.name"); // the console titles each view
    const root = document.documentElement;
    root.lang = locale;
    if (locale === "en" && boot.locale !== "en") root.dir = "ltr"; // the catalog failed: English
  }, [t, locale]);
  // Wait for the catalog rather than flash English text.
  if (catalog === undefined) return null;
  return (
    <ThemeCtx.Provider value={{ theme, t, setTheme, locale, boot, fmt }}>
      {isConsole ? (
        <Suspense fallback={null}>
          <Console />
        </Suspense>
      ) : (
        <>
          <ImpersonationBanner />
          <Router />
        </>
      )}
    </ThemeCtx.Provider>
  );
}

/** The language picker on the sign-in pages: shown when Gatehouse offers it. */
export function LanguagePicker() {
  const { t, locale, boot: b } = useUI();
  if (!b.picker || b.locales.length < 2) return null;
  return (
    <div className="gh-language mt-5 flex items-center justify-center gap-2 text-sm text-muted-foreground max-[30rem]:m-0 max-[30rem]:p-4">
      <label htmlFor="gh-language">{t("language.label")}</label>
      <NativeSelect
        id="gh-language"
        size="sm"
        className="gh-select bg-transparent dark:bg-transparent"
        value={locale}
        onChange={(e) => chooseLocale(e.target.value).catch(() => {})}
      >
        {b.locales.map((l) => (
          <NativeSelectOption key={l} value={l} lang={l}>
            {languageName(l)}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </div>
  );
}

/** While someone from the admin console is signed in as the user: who, until when, and the way back. */
function ImpersonationBanner() {
  const { t, fmt } = useUI();
  const [imp, setImp] = useState<Impersonation>();
  useEffect(() => {
    api.get<UIConfig>("/api/v1/config").then((c) => setImp(c.impersonation), () => {});
  }, []);
  if (!imp) return null;
  return (
    <div
      className="gh-impersonation sticky top-0 z-10 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 border-b border-destructive/30 bg-danger px-4 py-2.5 text-sm font-medium text-foreground"
      role="status"
    >
      <span>{t("impersonation.banner", { admin: imp.admin, time: fmt.dateTime(imp.expires_at) })}</span>
      <Button
        variant="outline"
        size="sm"
        className="gh-button gh-button-small border-input bg-card dark:bg-card"
        onClick={() => api.post<Redirect>("/api/v1/account/impersonation/end", imp.csrf).then((r) => go(r.redirect), () => go(`${window.location.pathname}`))}
      >
        {t("impersonation.end")}
      </Button>
    </div>
  );
}

function Router() {
  const p = page();
  switch (p) {
    case "login":
    case "consent":
    case "logout":
    case "organization":
      return <InteractionPage />;
    case "logged-out":
      return <LoggedOut />;
    case "signup":
      return <Signup />;
    case "forgot":
      return <Forgot />;
    case "reset":
      return <Reset />;
    case "verify":
      return <Verify />;
    case "email-login":
      return <EmailLogin />;
    case "actions":
      return <ActionsPage />;
    case "account":
      return <Account />;
    case "device":
      return new URLSearchParams(window.location.search).has("i") ? <InteractionPage /> : <DeviceEntry />;
    case "error":
      return <ErrorPage code={new URLSearchParams(window.location.search).get("code") ?? "server_error"} />;
    default:
      return <ErrorPage code="not_found" />;
  }
}

function InteractionPage() {
  const { setTheme } = useUI();
  const [ix, setIx] = useState<Interaction>();
  const [err, setErr] = useState<string>();
  const id = new URLSearchParams(window.location.search).get("i") ?? "";
  useEffect(() => {
    if (!id) {
      setErr("expired");
      return;
    }
    api.get<Interaction>(`/api/v1/interactions/${encodeURIComponent(id)}`).then(
      (x) => {
        setTheme(x.theme);
        setIx(x);
      },
      (e) => {
        setErr(e instanceof ApiError ? e.code : "server_error");
      },
    );
  }, [id]);
  if (err) return <ErrorPage code={err} />;
  if (!ix) return <Loading />;
  switch (ix.stage) {
    case "login":
    case "mfa":
      return <Login ix={ix} id={id} />;
    case "consent":
      return <Consent ix={ix} id={id} />;
    case "logout":
      return <Logout ix={ix} id={id} />;
    case "device":
      return <DeviceApprove ix={ix} id={id} />;
    case "organization":
      return <OrganizationPicker ix={ix} id={id} />;
  }
}

/**
 * While the page's data is on its way: the themed background, and only if it takes a moment
 * an empty card (gh-late, index.css), so a fast page never flickers.
 */
export function Loading({ wide }: { wide?: boolean }) {
  const { t } = useUI();
  return (
    <main className={pageClass(wide)} aria-busy="true">
      <CardBox className={cn(cardClass(wide), "gh-late", wide ? "h-[32rem]" : "h-[24rem]")}>
        <span className="sr-only" role="status">
          {t("loading")}
        </span>
      </CardBox>
    </main>
  );
}

const pageClass = (wide?: boolean) =>
  cn(
    "gh-page flex min-h-svh flex-col items-center px-4 py-12 text-[length:var(--gh-font-size,16px)] leading-normal",
    "bg-[radial-gradient(70rem_36rem_at_50%_-12rem,var(--bg-accent),transparent_70%)] bg-fixed",
    wide ? "justify-start" : "justify-center",
    "max-[30rem]:items-stretch max-[30rem]:p-0",
  );

const cardClass = (wide?: boolean) =>
  cn(
    "gh-card w-full rounded-2xl border-border bg-card p-8 shadow-card",
    wide ? "gh-card-wide max-w-[calc(var(--gh-card-width,26rem)*1.6)] gap-6 min-[44rem]:px-12 min-[44rem]:pt-11 min-[44rem]:pb-10" : "max-w-[var(--gh-card-width,25rem)] gap-5",
    "max-[30rem]:min-h-svh max-[30rem]:rounded-none max-[30rem]:border-0 max-[30rem]:px-5 max-[30rem]:shadow-none",
  );

export const CardCtx = createContext({ wide: false });
/** Whether the page's card is the wide one (or this is the account page) or a sign-in card. */
export const useCard = () => useContext(CardCtx);

/** The theme's logo, or its name in the brand font. `small`: in the account page's bar. */
export function Brand({ small }: { small?: boolean }) {
  const { theme, t } = useUI();
  return (
    <div className="gh-brand flex items-center">
      {theme?.logo ? (
        <picture>
          {theme.logo_dark && <source srcSet={theme.logo_dark} media="(prefers-color-scheme: dark)" />}
          <img className={cn("gh-logo block w-auto", small ? "h-8" : "h-[var(--gh-logo-height,48px)]")} src={theme.logo} alt={theme.name || t("app.name")} />
        </picture>
      ) : (
        // No name until the theme is known: it may have another, or hide it.
        <span className="gh-brand-name font-brand text-[1.375rem] font-semibold tracking-[0.01em]">{theme ? theme.name || t("app.name") : "\u00a0"}</span>
      )}
    </div>
  );
}

/**
 * The page: the theme's logo (or its name, in the brand font), the page's heading and a
 * line under it, then the content. A sign-in card is narrow and centred; `wide` is the
 * required-actions page's. On a phone the card is the page.
 */
export function Card({ children, wide, title, description }: { children?: ReactNode; wide?: boolean; title?: ReactNode; description?: ReactNode }) {
    return (
    <main className={pageClass(wide)}>
      <CardCtx.Provider value={{ wide: !!wide }}>
        <CardBox className={cardClass(wide)}>
          <header className={cn("flex flex-col gap-3.5", wide ? "items-start" : "items-center text-center")}>
            <Brand />
            {title && (
              <div className={cn(wide && "mt-2")}>
                <h1 className="font-heading text-[1.375rem] leading-tight font-semibold tracking-[-0.01em] text-balance">{title}</h1>
                {description && <div className="gh-subtitle mt-1 text-sm text-muted-foreground">{description}</div>}
              </div>
            )}
          </header>
          {children}
        </CardBox>
      </CardCtx.Provider>
      {!wide && <LanguagePicker />}
    </main>
  );
}
