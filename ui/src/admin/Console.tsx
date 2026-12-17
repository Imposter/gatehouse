import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { ApiError, go } from "../api";
import { errorCode } from "../ui";
import { adminApi, covers, type AdminApi, type ConsoleSession, type Level } from "./adminApi";
import { Dashboard } from "./Dashboard";
import { UserDetail, Users } from "./Users";
import { GroupDetail, Groups, OrgDetail, Orgs } from "./Directory";
import { Entities } from "./Entities";
import { Webhooks } from "./Webhooks";
import { Saml } from "./Saml";
import { Audit, Settings } from "./Audit";

// The admin console: <issuer>/admin/. One page; the hash says which view ("#/users/<id>").
// It signs in like any other page (the console's own sign-in, /admin/login), then calls
// the admin API with the session and its CSRF token. What it offers follows the
// caller's level; the server checks every call all the same.

interface ConsoleCtx {
  session: ConsoleSession;
  api: AdminApi;
  /** Whether the caller's level covers a level. */
  can: (l: Level) => boolean;
}

const Ctx = createContext<ConsoleCtx | null>(null);

export function useConsole(): ConsoleCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("outside the console");
  return c;
}

const returnKey = "gh-admin-return";

/** Signs in again (or with a second step), back to this view afterwards. */
export function signIn(url: string) {
  try {
    sessionStorage.setItem(returnKey, window.location.hash);
  } catch {
    /* storage off: back to the dashboard */
  }
  go(url);
}

/** The view to go back to after signing in again, once. */
function restoreView() {
  try {
    const h = sessionStorage.getItem(returnKey);
    sessionStorage.removeItem(returnKey);
    if (h && !window.location.hash) window.location.hash = h;
  } catch {
    /* storage off */
  }
}

/** The view the hash names: its parts after "#/". */
function route(): string[] {
  return window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
}

export const link = (...parts: string[]) => "#/" + parts.map(encodeURIComponent).join("/");

export function Console() {
  const { t, setTheme } = useUI();
  const [session, setSession] = useState<ConsoleSession>();
  const [err, setErr] = useState<string>();
  const [path, setPath] = useState(() => {
    restoreView();
    return route();
  });
  useEffect(() => {
    const on = () => setPath(route());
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
  const ctx = useMemo(
    () => session && { session, api: adminApi(session.csrf), can: (l: Level) => covers(session.level, l) },
    [session],
  );
  if (err) {
    return (
      <main className="gh-admin gh-admin-denied">
        <h1>{t("admin.title")}</h1>
        <p className="gh-alert gh-alert-error" role="alert">
          {t(err === "forbidden" ? "admin.no_access" : err === "impersonating" ? "error.impersonating" : "error.server_error")}
        </p>
      </main>
    );
  }
  if (!ctx) {
    return (
      <main className="gh-admin">
        <p className="gh-muted" aria-live="polite">
          {t("loading")}
        </p>
      </main>
    );
  }
  const [section = "dashboard", id] = path;
  const nav: [string, string, Level][] = [
    ["dashboard", "admin.nav.dashboard", "viewer"],
    ["users", "admin.nav.users", "viewer"],
    ["groups", "admin.nav.groups", "viewer"],
    ["organizations", "admin.nav.organizations", "viewer"],
    ["clients", "admin.nav.clients", "viewer"],
    ["resources", "admin.nav.resources", "viewer"],
    ["roles", "admin.nav.roles", "viewer"],
    ["webhooks", "admin.nav.webhooks", "viewer"],
    ["saml", "admin.nav.saml", "viewer"],
    ["audit", "admin.nav.audit", "viewer"],
    ["settings", "admin.nav.settings", "viewer"],
  ];
  return (
    <Ctx.Provider value={ctx}>
      <div className="gh-admin">
        <header className="gh-admin-header">
          <span className="gh-brand-name">{t("admin.title")}</span>
          <span className="gh-muted gh-small">{ctx.session.realm || ctx.session.issuer}</span>
          <span className="gh-push" />
          <span className="gh-small">
            {ctx.session.user.email || ctx.session.user.name || ctx.session.user.id} · {t(`admin.level.${ctx.session.level}`)}
          </span>
          <a className="gh-small" href={ctx.session.account_url}>
            {t("admin.your_account")}
          </a>
        </header>
        <div className="gh-admin-body">
          <nav className="gh-admin-nav" aria-label={t("admin.title")}>
            {nav.map(([key, label]) => (
              <a key={key} href={link(key)} aria-current={section === key ? "page" : undefined}>
                {t(label)}
              </a>
            ))}
          </nav>
          <main className="gh-admin-main">
            <View section={section} id={id} />
          </main>
        </div>
      </div>
    </Ctx.Provider>
  );
}

function View({ section, id }: { section: string; id?: string }) {
  switch (section) {
    case "users":
      return id ? <UserDetail key={id} id={id} /> : <Users />;
    case "groups":
      return id ? <GroupDetail key={id} name={id} /> : <Groups />;
    case "organizations":
      return id ? <OrgDetail key={id} id={id} /> : <Orgs />;
    case "clients":
      return <Entities key="client" kind="client" />;
    case "resources":
      return <Entities key="resource" kind="resource" />;
    case "roles":
      return <Entities key="role" kind="role" />;
    case "webhooks":
      return <Webhooks id={id} />;
    case "saml":
      return <Saml />;
    case "audit":
      return <Audit />;
    case "settings":
      return <Settings />;
    default:
      return <Dashboard />;
  }
}

// ---- shared pieces -------------------------------------------------------------------

/** An action's state: busy, and the error of the last one. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>();
  const run = async (f: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setErr(undefined);
    try {
      await f();
      return true;
    } catch (e) {
      if (e instanceof ApiError && e.code === "login_required" && e.loginUrl) go(e.loginUrl);
      setErr(e);
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { busy, err, run, clear: () => setErr(undefined) };
}

/** An action's error: what went wrong, the API's explanation, and a way to confirm it's you. */
export function ActionError({ err }: { err: unknown }) {
  const { t } = useUI();
  if (!err) return null;
  const code = errorCode(err);
  const text = t(`error.${code}`);
  const desc = err instanceof ApiError ? err.description : undefined;
  const login = err instanceof ApiError ? err.loginUrl : undefined;
  return (
    <div className="gh-alert gh-alert-error" role="alert">
      <p>{text.startsWith("error.") ? t("error.server_error") : text}</p>
      {desc && <p className="gh-small gh-admin-mono">{desc}</p>}
      {login && (code === "reauth_required" || code === "mfa_required") && (
        <button className="gh-button gh-button-small" onClick={() => signIn(login)}>
          {t("account.reauth_button")}
        </button>
      )}
    </div>
  );
}

/** A titled part of a view. */
export function Panel({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section className="gh-admin-panel">
      <div className="gh-admin-panel-head">
        <h2>{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** A table, or a line saying there is nothing to show. */
export function Table({ head, rows, empty }: { head: string[]; rows: ReactNode[][]; empty?: string }) {
  const { t } = useUI();
  if (rows.length === 0) return <p className="gh-muted">{empty ?? t("admin.none")}</p>;
  return (
    <div className="gh-admin-scroll">
      <table className="gh-admin-table">
        <thead>
          <tr>
            {head.map((h, i) => (
              <th key={i} scope="col">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((c, j) => (
                <td key={j}>{c}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Loads data for a view, and reloads it on demand. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T>();
  const [err, setErr] = useState<unknown>();
  const reload = () =>
    load().then(
      (d) => {
        setErr(undefined);
        setData(d);
      },
      (e) => {
        if (e instanceof ApiError && e.code === "login_required" && e.loginUrl) go(e.loginUrl);
        setErr(e);
      },
    );
  useEffect(() => {
    reload();
  }, deps);
  return { data, err, reload };
}

/** A view's loading line or error, while its data isn't there. */
export function Pending({ err }: { err: unknown }) {
  const { t } = useUI();
  return err ? <ActionError err={err} /> : <p className="gh-muted">{t("loading")}</p>;
}

/** A small text input with a label, for the console's forms. */
export function Input(props: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: string;
  required?: boolean;
  placeholder?: string;
}) {
  const id = "a-" + props.label.replace(/\W+/g, "-").toLowerCase();
  return (
    <div className="gh-field">
      <label htmlFor={id}>{props.label}</label>
      <input
        id={id}
        className="gh-input"
        type={props.type ?? "text"}
        value={props.value}
        required={props.required}
        placeholder={props.placeholder}
        onChange={(e) => props.onChange(e.target.value)}
      />
    </div>
  );
}

/** A source badge: "configuration file" (read-only here) or "database". */
export function SourceBadge({ source }: { source: string }) {
  const { t } = useUI();
  return <span className={source === "config" ? "gh-badge" : "gh-badge gh-badge-info"}>{t(source === "config" ? "admin.source.config" : "admin.source.database")}</span>;
}
