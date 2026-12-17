import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { appsApi } from "../api/apps";
import type { AccessRule } from "../api/apps";
import { useConsole, useRoute } from "../context";
import { linkWith } from "../route";
import { ActionError, Badge, Button, ChipsField, FilterChips, Icon, ListToolbar, localPage, RadioCards, SourceBadge, useList, useLoad } from "../components";
import { accessMode, filtersFromQuery, matchesFilters, parseSpec, queryFromFilters, type AccessMode, type ClientFilters, type FilterRow, type Problem, type Problems } from "./appsForm";
import "./apps.css";

// What the Applications pages share: their API, the access rule editor, the JSON view, the
// save bar, and the notes for definitions that can't be changed here.

/** The Applications area's API, with the session's CSRF token. */
export function useApps() {
  const { session } = useConsole();
  return useMemo(() => appsApi(session.csrf), [session.csrf]);
}

/** Whether this console user may change runtime definitions (admins, with runtime_config on). */
export function useCanEdit() {
  const { can, session } = useConsole();
  return can("admin") && session.runtime_config;
}

/** A field's problem in the user's language. */
export function useProblemText() {
  const { t } = useUI();
  return (p?: Problem) => (p ? t(`admin.apps.err.${p.key}`, p.vars) : undefined);
}

/** The problems' messages for a ListField, one per row: "redirect_uris.<i>". */
export function rowErrors(problems: Problems, field: string, rows: number, text: (p?: Problem) => string | undefined) {
  return Array.from({ length: rows }, (_, i) => text(problems[`${field}.${i}`]));
}

/** Source and status badges: the config file (with a lock) or the database, and "Not in use". */
export function EntityBadges({ source, problem, dirty }: { source: string; problem?: string; dirty?: boolean }) {
  const { t } = useUI();
  return (
    <span className="gh-admin-apps-badges">
      <SourceCell source={source} />
      {problem ? <Badge tone="danger">{t("admin.entities.not_in_use")}</Badge> : <Badge tone="success">{t("admin.apps.status.active")}</Badge>}
      {dirty && <Badge tone="warning">{t("admin.apps.unsaved")}</Badge>}
    </span>
  );
}

/** Why a definition is read-only here, or why it is left out (its problem, in the server's words). */
export function EntityNotes({ source, problem, kind }: { source: string; problem?: string; kind: "client" | "resource" | "role" }) {
  const { t, session } = useUIConsole();
  return (
    <>
      {problem && (
        <div className="gh-alert gh-alert-error" role="alert">
          <p>{t("admin.entities.problem")}</p>
          <p className="gh-admin-mono">{problem}</p>
        </div>
      )}
      {source === "config" ? (
        <p className="gh-admin-apps-note">
          <Icon name="lock" size={16} />
          <span>{t(`admin.apps.${kind}.config_note`)}</span>
        </p>
      ) : (
        !session.runtime_config && (
          <p className="gh-admin-apps-note">
            <Icon name="info" size={16} />
            <span>{t("admin.apps.runtime_off_note")}</span>
          </p>
        )
      )}
    </>
  );
}

function useUIConsole() {
  const { t } = useUI();
  const { session } = useConsole();
  return { t, session };
}

/** Who changed a runtime definition last, and when: "Last changed 09:30 by maya@acme.com". */
export function useChangedBy() {
  const { t, fmt } = useUI();
  return (e: { updated_at?: number; updated_by?: string; created_at?: number; created_by?: string }) => {
    const at = e.updated_at || e.created_at;
    if (!at) return undefined;
    const by = byName(e.updated_by || e.created_by);
    return by ? t("admin.apps.changed_by", { time: fmt.dateTime(at), who: by }) : t("admin.apps.changed", { time: fmt.dateTime(at) });
  };
}

/** "admin:<user ID>" (a console user) or "admin" (the token), as a short name. */
export function byName(by?: string) {
  if (!by) return "";
  return by.startsWith("admin:") ? by.slice("admin:".length) : by;
}

/**
 * An access rule: anyone, only the listed people (emails, domains, groups, user IDs), or,
 * where allowNone, no rule at all. Switching to "anyone" keeps the lists aside, so switching
 * back brings them back.
 */
export function AccessFields({
  legend,
  value,
  onChange,
  problems,
  prefix = "access",
  allowNone,
  noneLabel,
  noneDescription,
  groups,
  disabled,
  hint,
}: {
  legend: string;
  value?: AccessRule;
  onChange: (a: AccessRule | undefined) => void;
  problems: Problems;
  prefix?: string;
  allowNone?: boolean;
  noneLabel?: string;
  noneDescription?: string;
  groups: string[];
  disabled?: boolean;
  hint?: ReactNode;
}) {
  const { t } = useUI();
  const text = useProblemText();
  const lists = useRef<AccessRule>({});
  const mode = accessMode(value);
  const [picked, setPicked] = useState<AccessMode>(mode === "none" && value && !allowNone ? "listed" : mode);
  useEffect(() => {
    if (mode !== "none") setPicked(mode);
  }, [mode]);
  const shown: AccessMode = mode === "none" ? picked : mode;
  const choose = (m: AccessMode) => {
    setPicked(m);
    if (m === "any") {
      if (value && !value.any_user) lists.current = value;
      onChange({ any_user: true });
    } else if (m === "listed") {
      onChange({ ...lists.current, any_user: undefined });
    } else {
      if (value && !value.any_user) lists.current = value;
      onChange(undefined);
    }
  };
  const set = (k: "emails" | "domains" | "groups" | "subjects") => (v: string[]) => onChange({ ...(value ?? {}), any_user: undefined, [k]: v });
  const options = [
    { value: "any" as const, label: t("admin.apps.access.any"), description: t("admin.apps.access.any_d") },
    { value: "listed" as const, label: t("admin.apps.access.listed"), description: t("admin.apps.access.listed_d") },
    ...(allowNone ? [{ value: "none" as const, label: noneLabel ?? t("admin.apps.access.none"), description: noneDescription ?? t("admin.apps.access.none_d") }] : []),
  ];
  return (
    <>
      <RadioCards legend={legend} value={shown} onChange={choose} options={options} disabled={disabled} />
      {text(problems[prefix]) && (
        <p className="gh-admin-field-error" role="alert">
          {text(problems[prefix])}
        </p>
      )}
      {shown === "listed" && (
        <div className="gh-admin-apps-grid">
          <ChipsField label={t("admin.apps.access.emails")} values={value?.emails ?? []} onChange={set("emails")} placeholder={t("admin.apps.access.emails_ph")} error={text(problems[`${prefix}.emails`])} disabled={disabled} />
          <ChipsField label={t("admin.col.domains")} values={value?.domains ?? []} onChange={set("domains")} placeholder={t("admin.apps.access.domains_ph")} error={text(problems[`${prefix}.domains`])} disabled={disabled} />
          <ChipsField
            label={t("admin.nav.groups")}
            values={value?.groups ?? []}
            onChange={set("groups")}
            placeholder={t("admin.apps.access.groups_ph")}
            suggestions={groups}
            hint={hint ?? t("admin.apps.access.groups_hint")}
            error={text(problems[`${prefix}.groups`])}
            disabled={disabled}
          />
          <ChipsField
            label={t("admin.apps.access.subjects")}
            values={value?.subjects ?? []}
            onChange={set("subjects")}
            placeholder={t("admin.apps.access.subjects_ph")}
            hint={t("admin.apps.access.subjects_hint")}
            error={text(problems[`${prefix}.subjects`])}
            disabled={disabled}
          />
        </div>
      )}
    </>
  );
}

/**
 * The definition as JSON: the whole of it, including what the form doesn't show. Editing
 * it changes the same draft the form edits; text that isn't a JSON object is reported and
 * the draft keeps its last good value.
 */
export function JsonView<T extends object>({ spec, onChange, readOnly, onValidity }: { spec: T; onChange: (s: T) => void; readOnly: boolean; onValidity: (ok: boolean) => void }) {
  const { t } = useUI();
  const pretty = (v: unknown) => JSON.stringify(v, null, 2);
  const [text, setText] = useState(() => pretty(spec));
  const [err, setErr] = useState<string>();
  const last = useRef(spec);
  // The draft changed elsewhere (Discard): show it.
  useEffect(() => {
    if (spec !== last.current) {
      last.current = spec;
      setText(pretty(spec));
      setErr(undefined);
      onValidity(true);
    }
  }, [spec]);
  useEffect(() => () => onValidity(true), []);
  return (
    <div className="gh-admin-field">
      <label htmlFor="apps-json">{t("admin.entities.definition")}</label>
      <span id="apps-json-hint" className="gh-admin-hint">
        {t(readOnly ? "admin.apps.json.read_only" : "admin.apps.json.hint")}
      </span>
      <textarea
        id="apps-json"
        className="gh-input gh-admin-code gh-admin-apps-json"
        rows={24}
        value={text}
        readOnly={readOnly}
        spellCheck={false}
        aria-invalid={err ? true : undefined}
        aria-describedby={err ? "apps-json-hint apps-json-err" : "apps-json-hint"}
        onChange={(e) => {
          setText(e.target.value);
          const r = parseSpec<T>(e.target.value);
          if (r.spec) {
            last.current = r.spec;
            setErr(undefined);
            onValidity(true);
            onChange(r.spec);
          } else {
            setErr(r.error === "not_object" ? t("admin.apps.json.not_object") : `${t("admin.invalid_json")} ${r.error ?? ""}`);
            onValidity(false);
          }
        }}
      />
      {err && (
        <span id="apps-json-err" className="gh-admin-field-error">
          {err}
        </span>
      )}
    </div>
  );
}

/**
 * The bar under a long form: who changed it last (and the audit history), how many settings
 * changed and how many problems are left, Discard and Save. Sticky at the bottom of the view.
 */
export function SaveBar({
  changed,
  errors,
  changedBy,
  history,
  onDiscard,
  onSave,
  busy,
  err,
  saveLabel,
  hideDiscard,
}: {
  changed: number;
  errors: number;
  changedBy?: string;
  history?: string;
  onDiscard: () => void;
  onSave: () => void;
  busy: boolean;
  err: unknown;
  saveLabel: string;
  hideDiscard?: boolean;
}) {
  const { t } = useUI();
  const status = [changed ? t("admin.apps.changes", { n: String(changed) }) : t("admin.apps.no_changes"), errors ? t("admin.apps.errors", { n: String(errors) }) : ""].filter(Boolean).join(" · ");
  return (
    <div className="gh-admin-apps-savebar" role="region" aria-label={t("admin.apps.save_region")}>
      <ActionError err={err} />
      <div className="gh-admin-apps-savebar-row">
        {changedBy && <span className="gh-admin-muted gh-admin-apps-savebar-by">{changedBy}</span>}
        {history && <a href={history}>{t("admin.apps.history")}</a>}
        <span className="gh-admin-grow" />
        <span className={errors ? "gh-admin-apps-savebar-status gh-admin-field-error" : "gh-admin-apps-savebar-status gh-admin-muted"} aria-live="polite">
          {status}
        </span>
        {!hideDiscard && (
          <Button variant="ghost" onClick={onDiscard} disabled={!changed || busy}>
            {t("admin.apps.discard")}
          </Button>
        )}
        <Button variant="primary" onClick={onSave} busy={busy} disabled={!changed}>
          {saveLabel}
        </Button>
      </div>
    </div>
  );
}

/** Replaces the hash without a history entry (filters as they are typed), and tells the console. */
export function replaceHash(hash: string) {
  if (window.location.hash === hash) return;
  history.replaceState(history.state, "", hash);
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}

/** A list's filters, kept in the hash query (#/clients?q=acme&source=problems), and their setter. */
export function useRouteFilters(section: string) {
  const route = useRoute();
  const filters = filtersFromQuery(route.query);
  const set = (f: Partial<ClientFilters>) => replaceHash(linkWith(queryFromFilters({ ...filters, ...f }), section));
  return [filters, set] as const;
}

/**
 * An entity list's rows, filtered by the hash query and paged here (the API returns every
 * entity at once). row() gives what the filters look at.
 */
export function useEntityList<T>(section: string, load: () => Promise<T[]>, row: (x: T) => FilterRow) {
  const all = useLoad(load);
  const [filters, setFilters] = useRouteFilters(section);
  const list = useList<T, ClientFilters>({
    filters,
    deps: [all.data],
    load: ({ cursor, filters: f, limit }) => (all.data ? Promise.resolve(localPage(all.data.filter((x) => matchesFilters(row(x), f)), cursor, limit)) : new Promise(() => {})),
  });
  const key = JSON.stringify(filters);
  useEffect(() => {
    if (JSON.stringify(list.filters) !== key) list.setFilters(filters);
  }, [key]);
  const counts = {
    all: all.data?.length ?? 0,
    database: all.data?.filter((x) => row(x).source === "database").length ?? 0,
    config: all.data?.filter((x) => row(x).source === "config").length ?? 0,
    problems: all.data?.filter((x) => !!row(x).problem).length ?? 0,
  };
  return { all, list, filters, setFilters, counts };
}

/** The search box and the source chips over an entity list. */
export function EntityToolbar({
  label,
  placeholder,
  filters,
  setFilters,
  counts,
  total,
  noun,
}: {
  label: string;
  placeholder: string;
  filters: ClientFilters;
  setFilters: (f: Partial<ClientFilters>) => void;
  counts: { all: number; database: number; config: number; problems: number };
  total?: number;
  noun: string;
}) {
  const { t } = useUI();
  return (
    <ListToolbar search={{ label, placeholder, value: filters.q, onChange: (q) => setFilters({ q }) }} count={total !== undefined ? t("admin.apps.count", { n: String(total), what: noun }) : undefined}>
      <FilterChips
        label={t("admin.col.source")}
        value={filters.source}
        onChange={(source) => setFilters({ source })}
        options={[
          { value: "all", label: t("admin.apps.filter.all") },
          { value: "database", label: t("admin.source.database") },
          { value: "config", label: t("admin.source.config") },
          ...(counts.problems ? [{ value: "problems", label: t("admin.apps.filter.problems"), count: counts.problems }] : []),
        ]}
      />
    </ListToolbar>
  );
}

/** The source column: a lock beside the config file's. */
export function SourceCell({ source }: { source: string }) {
  return source === "config" ? (
    <span className="gh-admin-apps-lock">
      <Icon name="lock" size={14} />
      <SourceBadge source={source} />
    </span>
  ) : (
    <SourceBadge source={source} />
  );
}

/** The status column: in use, or left out with the server's reason. */
export function StatusCell({ problem }: { problem?: string }) {
  const { t } = useUI();
  return problem ? (
    <span title={problem}>
      <Badge tone="danger">{t("admin.entities.not_in_use")}</Badge>
    </span>
  ) : (
    <Badge tone="success">{t("admin.apps.status.active")}</Badge>
  );
}
