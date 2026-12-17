import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { loadTheme, type Theme } from "./theme";
import { makeStrings, type Strings } from "./strings";
import { Login } from "./pages/Login";
import { Consent } from "./pages/Consent";
import { Logout } from "./pages/Logout";
import { LoggedOut } from "./pages/LoggedOut";
import { Account } from "./pages/Account";
import { ErrorPage } from "./pages/ErrorPage";
import { Signup } from "./pages/Signup";
import { Forgot, Reset, Verify } from "./pages/Links";
import { DeviceApprove, DeviceEntry } from "./pages/Device";
import { api, ApiError, type Interaction } from "./api";

interface Ctx {
  theme?: Theme;
  t: Strings;
  setTheme: (name: string) => void;
}

const ThemeCtx = createContext<Ctx>({ t: makeStrings(), setTheme: () => {} });
export const useUI = () => useContext(ThemeCtx);

function page(): string {
  const parts = window.location.pathname.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? "account";
}

export function App() {
  const [theme, setThemeState] = useState<Theme>();
  const [themeName, setTheme] = useState<string>();
  useEffect(() => {
    if (!themeName) return;
    loadTheme(themeName).then(setThemeState, () => loadTheme("default").then(setThemeState, () => {}));
  }, [themeName]);
  const t = makeStrings(theme?.strings);
  useEffect(() => {
    document.title = t("app.name");
  }, [theme]);
  return (
    <ThemeCtx.Provider value={{ theme, t, setTheme }}>
      <Router />
    </ThemeCtx.Provider>
  );
}

function Router() {
  const p = page();
  switch (p) {
    case "login":
    case "consent":
    case "logout":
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
    </main>
  );
}
