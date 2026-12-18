import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { appsApi } from "../api/apps";
import type { AccessRule } from "../api/apps";
import { useConsole, useRoute } from "../context";
import { linkWith } from "../route";
import { ActionError, Badge, Button, ChipsField, FieldError, FilterChips, Hint, Icon, ListToolbar, localPage, Muted, RadioCards, SectionNav, SourceBadge, useList, useLoad, type CountNoun, type SectionItem } from "../components";
import {
  accessMode,
  filtersFromQuery,
  matchesFilters,
  parseSpec,
  problemSummary,
  queryFromFilters,
  type AccessMode,
  type ClientFilters,
  type FilterRow,
  type Problem,
  type Problems,
} from "./appsForm";

// What the Applications pages share: their API, the list cells (name, source, status), the
// access rule editor, the JSON view, the editor's layout and save bar, and the notes for
// definitions that can't be changed here.

/** The Applications area's API, with the session's CSRF token. */
export function useApps() {
  const { session } = useConsole();
  return useMemo(() => appsApi(session.csrf), [session.csrf]);
}

/** Whether this console user may change runtime definitions (admins, with runtime_config on). */
export function useCanEdit() {
  const { can, session } = useConsole();
  return can("admin") && (session.runtime_config || session.config_file);
}

/** Whether an entity from this source can be changed here: the database's always, the
 * configuration file's when changes are saved to it. */
export function useEditableSource() {
  const { session } = useConsole();
  return (source?: string) => source !== "config" || session.config_file;
}

/** Whether clients, resources and roles are changed in the configuration file. */
export function useFileWrites() {
  return useConsole().session.config_file;
}

/** The apps pages' subtitle: where changes go. */
export function useWhereChangesGo() {
  const { session } = useConsole();
  return session.config_file ? "admin.apps.file_on" : session.runtime_config ? "admin.apps.runtime_on" : "admin.apps.runtime_off";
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

/**
 * Why a definition is left out, as a short sentence in the user's language ("Redirect URI 2
 * must use https"): from the server's text and the form's own checks (appsForm's
 * problemSummary).
 */
export function useProblemSummary() {
  const { t } = useUI();
  return (raw: string, local: Problems, sections: Record<string, string[]>) => {
    const s = problemSummary(raw, local, sections);
    return t(`admin.apps.problem.${s.key}`, {
      n: String(s.n ?? ""),
      section: s.section ? t(`admin.apps.sec.${s.section}`) : "",
    });
  };
}

/** The grid two fields sit side by side in (one column on a phone). */
export const formGrid = "grid grid-cols-1 gap-4 md:grid-cols-2";

/** A muted note with an icon: why something is read-only. */
export function AppsNote({ icon = "lock", children }: { icon?: "lock" | "info"; children: ReactNode }) {
  return (
    <p className="m-0 flex items-start gap-2 text-[0.8125rem] text-muted-foreground">
      <Icon name={icon} size={16} className="mt-0.5 shrink-0" />
      <span>{children}</span>
    </p>
  );
}

/** A list's first cell: the display name over its ID (mono, muted). */
export function NameCell({ name, id }: { name?: string; id: string }) {
  return (
    <span className="flex min-w-36 flex-col leading-snug max-md:min-w-0 max-md:items-start">
      <span className="break-words">{name || id}</span>
      {name && name !== id && (
        <span className="block max-w-72 truncate font-mono text-xs font-normal text-muted-foreground max-md:max-w-[55vw]" title={id}>
          {id}
        </span>
      )}
    </span>
  );
}

/** A table cell's pills on one row (BadgeList shows three, then "+N"). */
export function PillRow({ children }: { children: ReactNode }) {
  return <span className="block [&>span]:flex-nowrap">{children}</span>;
}

/** Source and status badges: the config file (with a lock) or the database, and "Not in use". */
export function EntityBadges({ source, problem, dirty }: { source: string; problem?: string; dirty?: boolean }) {
  const { t } = useUI();
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      <SourceCell source={source} />
      {problem ? <Badge tone="danger">{t("admin.entities.not_in_use")}</Badge> : <Badge tone="success">{t("admin.apps.status.active")}</Badge>}
      {dirty && <Badge tone="warning">{t("admin.apps.unsaved")}</Badge>}
    </span>
  );
}

/**
 * Why a definition is read-only here, or why it is left out: a sentence first (summary),
 * the server's own words under it in small mono text.
 */
export function EntityNotes({ source, problem, summary, kind }: { source: string; problem?: string; summary?: string; kind: "client" | "resource" | "role" }) {
  const { t } = useUI();
  const { session } = useConsole();
  return (
    <>
      {problem && (
        <div className="flex items-start gap-2.5 rounded-xl border border-destructive/25 bg-danger px-3.5 py-3 text-danger-foreground" role="alert">
          <Icon name="alert" className="mt-0.5 shrink-0" />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <p className="m-0 font-medium">{summary ?? t("admin.apps.problem.other")}</p>
            <p className="m-0 text-[0.8125rem]">{t("admin.entities.problem")}</p>
            <p className="m-0 font-mono text-xs break-words whitespace-pre-wrap opacity-90">{problem}</p>
          </div>
        </div>
      )}
      {session.config_file ? null : source === "config" ? <AppsNote>{t(`admin.apps.${kind}.config_note`)}</AppsNote> : !session.runtime_config && <AppsNote icon="info">{t("admin.apps.runtime_off_note")}</AppsNote>}
    </>
  );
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
      <ProblemLine>{text(problems[prefix])}</ProblemLine>
      {shown === "listed" && (
        <div className={formGrid}>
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

/** A problem that belongs to a group of controls rather than one field (an alert); nothing without one. */
export function ProblemLine({ children }: { children?: ReactNode }) {
  if (!children) return null;
  return (
    <p className="m-0 text-[0.8125rem] text-destructive" role="alert">
      {children}
    </p>
  );
}

/** Muted help text under a section (a paragraph, not tied to one field). */
export function SectionHint({ children }: { children: ReactNode }) {
  return <p className="m-0 text-[0.8125rem] text-muted-foreground">{children}</p>;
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
    <div className="flex min-w-0 flex-col gap-1.5">
      <Label htmlFor="apps-json" className="text-sm leading-snug font-semibold">
        {t("admin.entities.definition")}
      </Label>
      <Hint id="apps-json-hint">{t(readOnly ? "admin.apps.json.read_only" : "admin.apps.json.hint")}</Hint>
      <Textarea
        id="apps-json"
        className={cn("min-h-96 resize-y bg-input-background font-mono text-[0.8125rem] leading-relaxed [field-sizing:fixed]", readOnly && "bg-muted")}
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
      {err && <FieldError id="apps-json-err">{err}</FieldError>}
    </div>
  );
}

/**
 * An editor's settings: the section list beside the form (above it, scrolling sideways, on a
 * phone). The form's controls keep clear of the sticky save bar when focused.
 */
export function EditorLayout({ label, sections, children }: { label: string; sections: SectionItem[]; children: ReactNode }) {
  return (
    <div className="grid grid-cols-1 items-start gap-4 md:grid-cols-[11.5rem_minmax(0,1fr)] md:gap-6">
      <div className="min-w-0 max-md:sticky max-md:top-14 max-md:z-[4] max-md:-mx-4 max-md:bg-background max-md:px-4 max-md:py-1 md:sticky md:top-18">
        <SectionNav label={label} sections={sections} />
      </div>
      <div className="flex min-w-0 flex-col gap-4 [&_input]:scroll-mb-32 [&_textarea]:scroll-mb-32 [&_button]:scroll-mb-32">{children}</div>
    </div>
  );
}

/** The on/off rows of a section, one under another (the first without its top rule). */
export function ToggleRows({ children }: { children: ReactNode }) {
  return <div className="flex flex-col [&>*:first-child]:border-t-0 [&>*:first-child]:pt-0">{children}</div>;
}

/**
 * The bar under a long form: who changed it last (and the audit history), how many settings
 * changed and how many problems are left, Discard and Save. It sits after the form, and
 * sticks to the bottom of the window only while there are unsaved changes, so it never
 * covers the form while you only read it.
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
    <div
      className={cn("z-[5] flex flex-col gap-2 rounded-xl border bg-card px-4 py-3 shadow-panel max-md:px-3 max-md:py-2.5", (changed > 0 || !!err) && "sticky bottom-3 shadow-dialog max-md:bottom-2")}
      role="region"
      aria-label={t("admin.apps.save_region")}
    >
      <ActionError err={err} />
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        {changedBy && <span className="text-[0.8125rem] text-muted-foreground max-md:hidden">{changedBy}</span>}
        {history && (
          <a href={history} className="text-[0.8125rem]">
            {t("admin.apps.history")}
          </a>
        )}
        <span className="min-w-0 flex-1 max-md:hidden" />
        <span className={cn("text-[0.8125rem] max-md:flex-[1_0_100%]", errors ? "text-destructive" : "text-muted-foreground")} aria-live="polite">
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
  noun: CountNoun;
}) {
  const { t } = useUI();
  return (
    <ListToolbar search={{ label, placeholder, value: filters.q, onChange: (q) => setFilters({ q }) }} count={total} noun={noun}>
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
    <span className="inline-flex items-center gap-1 whitespace-nowrap text-muted-foreground">
      <Icon name="lock" size={14} className="shrink-0" />
      <SourceBadge source={source} />
    </span>
  ) : (
    <SourceBadge source={source} />
  );
}

/**
 * The status column: Active, or Not in use with why under it as a short sentence (summary),
 * the server's words in its title.
 */
export function StatusCell({ problem, summary }: { problem?: string; summary?: string }) {
  const { t } = useUI();
  return problem ? (
    <span className="flex flex-col items-start gap-0.5 max-md:items-end" title={problem}>
      <Badge tone="danger">{t("admin.entities.not_in_use")}</Badge>
      {summary && <Muted className="block max-w-56 text-xs whitespace-normal max-md:text-end">{summary}</Muted>}
    </span>
  ) : (
    <Badge tone="success">{t("admin.apps.status.active")}</Badge>
  );
}
