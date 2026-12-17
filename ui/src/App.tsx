import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { loadTheme, type Theme } from "./theme";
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
import { Console } from "./admin/Console";

interface Ctx {
  theme?: Theme;
  t: Strings;
  setTheme: (name: string) => void;
  /** The page's language, and dates and times in it. */
  locale: string;
  boot: Boot;
  fmt: ReturnType<typeof formatter>;
}

const boot = readBoot();

const ThemeCtx = createContext<Ctx>({ t: makeStrings(), setTheme: () => {}, locale: "en", boot, fmt: formatter("en") });
export const useUI = () => useContext(ThemeCtx);

function page(): string {
  const parts = window.location.pathname.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? "account";
}

export function App() {
  const [theme, setThemeState] = useState<Theme>();
  const [themeName, setTheme] = useState<string>();
  // undefined: still loading; null: English, built in.
  const [catalog, setCatalog] = useState<Record<string, string> | null | undefined>(boot.locale === "en" ? null : undefined);
  useEffect(() => {
    if (!themeName) return;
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
        <Console />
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
    <div className="gh-language">
      <label htmlFor="gh-language">{t("language.label")}</label>
      <select id="gh-language" className="gh-select" value={locale} onChange={(e) => chooseLocale(e.target.value).catch(() => {})}>
        {b.locales.map((l) => (
          <option key={l} value={l} lang={l}>
            {languageName(l)}
          </option>
        ))}
      </select>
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
    <div className="gh-impersonation" role="status">
      <span>{t("impersonation.banner", { admin: imp.admin, time: fmt.dateTime(imp.expires_at) })}</span>
      <button
        className="gh-button gh-button-small"
        onClick={() => api.post<Redirect>("/api/v1/account/impersonation/end", imp.csrf).then((r) => go(r.redirect), () => go(`${window.location.pathname}`))}
      >
        {t("impersonation.end")}
      </button>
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
        setTheme("default");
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

export function Loading() {
  const { t } = useUI();
  return (
    <Card>
      <p className="gh-muted" aria-live="polite">
        {t("loading")}
      </p>
    </Card>
  );
}

export function Card({ children, wide }: { children: ReactNode; wide?: boolean }) {
  const { theme, t } = useUI();
  return (
    <main className="gh-page">
      <div className={wide ? "gh-card gh-card-wide" : "gh-card"}>
        <header className="gh-brand">
          {theme?.logo ? (
            <picture>
              {theme.logo_dark && <source srcSet={theme.logo_dark} media="(prefers-color-scheme: dark)" />}
              <img className="gh-logo" src={theme.logo} alt={theme.name || t("app.name")} />
            </picture>
          ) : (
            <span className="gh-brand-name">{theme?.name || t("app.name")}</span>
          )}
        </header>
        {children}
      </div>
      {!wide && <LanguagePicker />}
    </main>
  );
}
