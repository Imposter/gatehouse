import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { useOps, type Setting, type SettingsDoc } from "./api/ops";
import { useConsole, usePage, useRoute } from "./context";
import {
  ActionError,
  Badge,
  Button,
  EmptyState,
  Field,
  FilterChips,
  Icon,
  ListToolbar,
  PageHeader,
  Panel,
  Pending,
  SectionNav,
  useAsyncAction,
  useCopy,
  useFormat,
  useLoad,
  useToast,
  type Tone,
} from "./components";
import { redacted, redactedCount, sectionOfKey, settingKeys, settingOrigin, settingsSections, settingTarget, settingText, type SettingOrigin } from "./opsMath";
import { link } from "./route";
import { CodeBlock } from "./pages/opsParts";
import { formFirst, hasForm, summarize, type SchemaField } from "./settingsForm";
import { readTree, SettingForm } from "./SettingForm";
import { WordsProvider } from "./settingsWords";
import { TestSendButton, testKindOf } from "./TestSend";
import { CheckStatus, isStale, savable, useLiveCheck } from "./ChangeCheck";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";

/** One section of the view: its settings, in the view's order. */
interface Section {
  id: string;
  settings: Setting[];
}

/** Groups the settings into the view's sections, in the view's order (a section's keys in its order). */
function sectionsOf(settings: Setting[]): Section[] {
  const byId = new Map<string, Section>();
  const rank = (k: string) => (settingKeys.includes(k) ? settingKeys.indexOf(k) : settingKeys.length);
  for (const st of [...settings].sort((x, y) => rank(x.key) - rank(y.key))) {
    const id = sectionOfKey(st.key);
    let sec = byId.get(id);
    if (!sec) byId.set(id, (sec = { id, settings: [] }));
    sec.settings.push(st);
  }
  const order = [...settingsSections.map((x) => x.id), "other"];
  return order.map((id) => byId.get(id)).filter((x): x is Section => !!x);
}

/** A setting's name and what it's for; a key the view doesn't know is its own name. */
function useSettingText() {
  const { t } = useUI();
  return (key: string) => (settingKeys.includes(key) ? { title: t(`admin.ops.set.key.${key}`), desc: t(`admin.ops.set.key.${key}.desc`) } : { title: key, desc: "" });
}

/**
 * Settings: each top-level setting of the realm, named and described, with its values at a
 * glance and where they come from (the realm's entry, every realm's, the defaults); for
 * admins, Edit opens it in a side panel that checks the change as it's made.
 */
export function Settings() {
  const { t, locale } = useUI();
  const ops = useOps();
  const { session, can } = useConsole();
  usePage({ title: t("admin.nav.settings") });
  const { data, err, reload } = useLoad(() => ops.settings());
  // The settings' shapes, for the forms (without them, the editor is the YAML alone).
  const schema = useLoad(() => ops.settingsSchema().catch(() => ({ settings: [] })));
  const shapes = useMemo(() => new Map((schema.data?.settings ?? []).map((f) => [f.name ?? "", f])), [schema.data]);
  // The fields' words in the page's language (without them, the schema's English).
  const words = useLoad(() => ops.settingsWords(locale).catch(() => undefined));
  const realm = data?.realm || session.realm;
  const editable = !!data?.editable && can("admin");
  return (
    <>
      <PageHeader title={t("admin.nav.settings")} subtitle={t("admin.ops.set.subtitle")} />
      {data && <EditNote editable={editable} doc={data} realm={realm} body={editable ? "admin.ops.set.editable_body" : undefined} />}
      <WordsProvider words={words.data?.words}>{!data ? <Pending err={err} onRetry={reload} /> : <Sections doc={data} editable={editable} reload={reload} shapes={shapes} />}</WordsProvider>
    </>
  );
}

/** One line under the header: whether changes can be made here, and the realm. */
export function EditNote({ editable, doc, realm, body }: { editable: boolean; doc: SettingsDoc; realm?: string; body?: string }) {
  const { t } = useUI();
  return (
    <p className="m-0 -mt-2 flex items-start gap-2 text-[0.8125rem] text-muted-foreground" role="note">
      <Icon name={editable ? "info" : "lock"} size={14} className="mt-0.5" />
      <span>
        {t(editable ? body! : doc.editable ? "admin.ops.set.admins_only" : "admin.ops.set.readonly_body")}
        {realm && doc.multi && <span className="whitespace-nowrap"> · {t("admin.ops.set.realm", { realm })}</span>}
      </span>
    </p>
  );
}

function CopyYaml({ yaml }: { yaml: string }) {
  const { t } = useUI();
  const copy = useCopy();
  return (
    <Button icon="copy" onClick={() => copy(yaml, "YAML")}>
      {t("admin.ops.set.copy_yaml")}
    </Button>
  );
}

/** The text with each case-insensitive match of q marked. */
function marked(text: string, q: string, key: string): ReactNode[] {
  if (!q) return [text];
  const out: ReactNode[] = [];
  const lower = text.toLowerCase();
  let at = 0;
  for (let i = lower.indexOf(q); i >= 0; i = lower.indexOf(q, at)) {
    if (i > at) out.push(text.slice(at, i));
    out.push(
      <mark key={`${key}-${i}`} className="rounded-sm bg-warning text-warning-foreground">
        {text.slice(i, i + q.length)}
      </mark>,
    );
    at = i + q.length;
  }
  if (at < text.length) out.push(text.slice(at));
  return out;
}

const keyLine = /^(\s*(?:- )?)([^\s#:'"][^:]*?)(:)(?=\s|$)(.*)$/;

/** YAML with its keys in the accent colour, redacted secrets in the warning colour, and search matches marked. */
function YamlText({ yaml, q }: { yaml: string; q: string }) {
  const lines = yaml.split("\n");
  return (
    <>
      {lines.map((line, i) => {
        const m = keyLine.exec(line);
        const value = (v: string, k: string) => {
          const parts = v.split(redacted);
          return parts.flatMap((p, j) => [
            ...marked(p, q, `${k}-${j}`),
            j < parts.length - 1 ? (
              <span key={`${k}-r${j}`} className="text-warning-foreground">
                {redacted}
              </span>
            ) : null,
          ]);
        };
        return (
          <span key={i}>
            {m ? (
              <>
                {m[1]}
                <span className="text-primary">{marked(m[2], q, `${i}k`)}</span>
                {m[3]}
                {value(m[4], `${i}v`)}
              </>
            ) : (
              value(line, `${i}l`)
            )}
            {i < lines.length - 1 ? "\n" : null}
          </span>
        );
      })}
    </>
  );
}

type Shown = "set" | "all";

function Sections({ doc, editable, reload, shapes }: { doc: SettingsDoc; editable: boolean; reload: () => unknown; shapes: Map<string, SchemaField> }) {
  const { t } = useUI();
  const f = useFormat();
  const text = useSettingText();
  const [q, setQ] = useState("");
  const [editing, setEditing] = useState<string>();
  // ?setting=<key> (the Features page's links) opens at that setting's row, among all of
  // them when it's only at its default.
  const want = useRoute().query.setting;
  const wantDefault = !!want && doc.settings.some((st) => st.key === want && st.source === "default");
  const [shownFilter, setShown] = useState<Shown>(wantDefault ? "all" : "set");
  useEffect(() => {
    if (!want) return;
    if (wantDefault) setShown("all");
    setQ("");
    const id = requestAnimationFrame(() => document.getElementById(`setting-${want}`)?.scrollIntoView({ block: "center" }));
    return () => cancelAnimationFrame(id);
  }, [want, wantDefault]);
  const all = useMemo(() => sectionsOf(doc.settings), [doc.settings]);
  const secrets = redactedCount(doc.yaml);
  const label = (id: string) => t(`admin.ops.set.section.${id}`);
  const needle = q.trim().toLowerCase();
  const isSet = (st: Setting) => st.source !== "default";
  const matches = (st: Setting) => {
    if (!needle) return true;
    const { title, desc } = text(st.key);
    return [st.key, title, desc, st.realm_yaml, st.top_yaml, st.effective].some((y) => y?.toLowerCase().includes(needle));
  };
  const shown = all
    .map((sec) => ({ ...sec, settings: sec.settings.filter((st) => (shownFilter === "all" || isSet(st)) && matches(st)) }))
    .filter((sec) => sec.settings.length > 0);
  const count = shown.reduce((n, sec) => n + sec.settings.length, 0);
  const setCount = doc.settings.filter(isSet).length;
  const open = editing ? doc.settings.find((st) => st.key === editing) : undefined;
  return (
    <div className="grid grid-cols-1 items-start gap-6 md:grid-cols-[11.5rem_minmax(0,1fr)]">
      <SectionNav label={t("admin.ops.set.sections")} sections={shown.map((sec) => ({ id: `set-${sec.id}`, label: label(sec.id) }))} />
      <div className="flex min-w-0 flex-col gap-4">
        <ListToolbar
          search={{ label: t("admin.ops.set.search"), placeholder: t("admin.ops.set.search_placeholder"), value: q, onChange: setQ }}
          count={count}
          noun="settings"
          note={secrets ? f.count(secrets, "secrets_redacted") : undefined}
        >
          <CopyYaml yaml={doc.yaml} />
        </ListToolbar>
        <FilterChips<Shown>
          label={t("admin.ops.set.filter")}
          value={shownFilter}
          onChange={setShown}
          options={[
            { value: "set", label: t("admin.ops.set.filter.set"), count: setCount },
            { value: "all", label: t("admin.ops.set.filter.all"), count: doc.settings.length },
          ]}
        />
        {shown.length === 0 && (
          <EmptyState
            title={t("admin.ops.set.no_match")}
            action={
              <Button
                onClick={() => {
                  setQ("");
                  setShown("all");
                }}
              >
                {t("admin.ops.set.clear_search")}
              </Button>
            }
          />
        )}
        {shown.map((sec) => (
          <Panel key={sec.id} id={`set-${sec.id}`} title={label(sec.id)} flush>
            <ul className="m-0 flex list-none flex-col divide-y divide-border-subtle p-0">
              {sec.settings.map((st) => (
                <SettingRow key={st.key} setting={st} doc={doc} editable={editable} q={needle} onEdit={() => setEditing(st.key)} highlight={st.key === want} />
              ))}
            </ul>
          </Panel>
        ))}
      </div>
      <Sheet open={!!open} onOpenChange={(v) => !v && setEditing(undefined)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-2xl">
          {open && doc.hash && <SettingEditor key={open.key} setting={open} doc={doc} hash={doc.hash} onClose={() => setEditing(undefined)} reload={reload} shape={shapes.get(open.key)} />}
        </SheetContent>
      </Sheet>
    </div>
  );
}

const originTone: Record<SettingOrigin, Tone> = { realm: "primary", inherited: "neutral", server: "info", file: "neutral", default: "neutral" };

/** How many of a setting's values its row shows; the rest are a count. */
const factsShown = 4;

/** A setting's values at a glance: up to a few fields with their values, secrets marked. */
function Summary({ yaml }: { yaml: string }) {
  const { t } = useUI();
  const facts = summarize(yaml);
  if (!facts) return null;
  if (facts.length === 0) return <p className="m-0 text-[0.8125rem] text-muted-foreground">{t("admin.ops.set.empty_value")}</p>;
  const shown = facts.slice(0, factsShown);
  return (
    <dl className="m-0 flex flex-wrap gap-x-4 gap-y-1 text-[0.8125rem]">
      {shown.map((x) => (
        <div key={x.path} className="flex min-w-0 max-w-full items-baseline gap-1.5" dir="ltr">
          {x.path && <dt className="shrink-0 font-mono text-xs text-muted-foreground">{x.path}</dt>}
          <dd className={x.value === redacted ? "m-0 truncate font-mono text-xs text-warning-foreground" : "m-0 truncate font-mono text-xs text-foreground"}>{x.value}</dd>
        </div>
      ))}
      {facts.length > shown.length && <div className="text-xs text-muted-foreground">{t("admin.ops.set.more", { n: String(facts.length - shown.length) })}</div>}
    </dl>
  );
}

/** One setting: its name, what it's for, where its value comes from and its values at a glance; its YAML on request; Edit for admins. */
function SettingRow({ setting: st, doc, editable, q, onEdit, highlight }: { setting: Setting; doc: SettingsDoc; editable: boolean; q: string; onEdit: () => void; highlight: boolean }) {
  const { t } = useUI();
  const { can } = useConsole();
  const { title, desc } = useSettingText()(st.key);
  const [yamlOpen, setYamlOpen] = useState(false);
  const origin = settingOrigin(st, doc.multi);
  // A provider that's set up can be tried: a message sent now, with its answer.
  const testKind = st.source !== "default" && can("admin") ? testKindOf[st.key] : undefined;
  const own = st.source === "realm" ? st.realm_yaml : st.source === "top" ? st.top_yaml : undefined;
  const elsewhere = st.locked === "elsewhere" && (st.key === "clients" || st.key === "resources" || st.key === "roles");
  // The badge says where the value comes from where that's worth saying: a realm's own value,
  // or a shared or server-wide one when the file has realms.
  const showOrigin = origin === "realm" || origin === "inherited" || origin === "server";
  // A search that matches only inside the YAML opens it, so the match shows.
  const inYaml = !!q && !!own && own.toLowerCase().includes(q);
  const showYaml = yamlOpen || inYaml;
  return (
    <li className={highlight ? "flex min-w-0 flex-col gap-2 bg-primary/5 px-4 py-3.5" : "flex min-w-0 flex-col gap-2 px-4 py-3.5"} id={`setting-${st.key}`}>
      <div className="flex flex-wrap items-start gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h3 className="m-0 text-sm font-semibold text-foreground">{title}</h3>
            <code className="font-mono text-xs text-muted-foreground" dir="ltr">{st.key}</code>
            {showOrigin && <Badge tone={originTone[origin]}>{t(`admin.ops.set.origin.${origin}`)}</Badge>}
            {st.restart && <Badge tone="warning">{t("admin.ops.set.restart")}</Badge>}
          </div>
          {desc && <p className="m-0 text-[0.8125rem] text-muted-foreground">{desc}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {testKind && <TestSendButton kind={testKind} />}
          {elsewhere ? (
            <a href={link(st.key)} className="text-[0.8125rem] font-semibold text-primary">
              {t("admin.ops.set.open_page", { page: t(`admin.nav.${st.key}`) })}
            </a>
          ) : st.locked ? (
            <span className="flex items-center gap-1.5 text-[0.8125rem] text-muted-foreground">
              <Icon name="lock" size={14} />
              {t(`admin.ops.set.locked.${st.locked}`)}
            </span>
          ) : (
            editable &&
            doc.hash && (
              <Button small icon={own === undefined ? "plus" : "edit"} onClick={onEdit} aria-label={t("admin.ops.set.edit_named", { name: title })}>
                {t(own === undefined ? "admin.ops.set.set_up" : "admin.ops.set.edit")}
              </Button>
            )
          )}
        </div>
      </div>
      {own !== undefined ? <Summary yaml={own} /> : <p className="m-0 text-[0.8125rem] text-muted-foreground">{t("admin.ops.set.not_set")}</p>}
      <div className="flex flex-col gap-2">
        <button type="button" className="flex w-fit cursor-pointer items-center gap-1 border-0 bg-transparent p-0 text-xs font-medium text-muted-foreground hover:text-foreground" aria-expanded={showYaml} onClick={() => setYamlOpen(!showYaml)}>
          <Icon name={showYaml ? "chevronDown" : "chevronRight"} size={14} className={showYaml ? undefined : "rtl:-scale-x-100"} />
          {t(showYaml ? "admin.ops.set.hide_yaml" : "admin.ops.set.show_yaml")}
        </button>
        {showYaml && <YamlViews setting={st} own={own} q={q} />}
      </div>
    </li>
  );
}

type View = "file" | "shared" | "effective";

/** A setting's YAML: the file's text for it, the shared value a realm's overrides, and what applies. */
function YamlViews({ setting: st, own, q }: { setting: Setting; own?: string; q: string }) {
  const { t } = useUI();
  const views: { value: View; label: string; yaml?: string }[] = [
    { value: "file", label: t("admin.ops.set.origin.file"), yaml: own },
    { value: "shared", label: t("admin.ops.set.overrides"), yaml: st.source === "realm" ? st.top_yaml : undefined },
    { value: "effective", label: t("admin.ops.set.effective"), yaml: st.effective },
  ].filter((v): v is { value: View; label: string; yaml: string } => !!v.yaml);
  const [view, setView] = useState<View>(views[0]?.value ?? "effective");
  const cur = views.find((v) => v.value === view) ?? views[0];
  if (!cur) return null;
  return (
    <div className="flex flex-col gap-2">
      {views.length > 1 && <FilterChips<View> label={t("admin.ops.set.yaml_view")} value={cur.value} onChange={setView} options={views.map(({ value, label }) => ({ value, label }))} />}
      <CodeBlock label={cur.label}>
        <YamlText yaml={cur.yaml!.replace(/\n$/, "")} q={q} />
      </CodeBlock>
    </div>
  );
}

type Mode = "form" | "yaml";

/**
 * The editor of one setting, in a side panel: where the change goes (this realm or every
 * realm, where both are possible), the setting as a form made from its shape or as its YAML,
 * and the server's check of the change as it's made (the file's diff, and whether the
 * server would load it); Save when the check passes.
 */
function SettingEditor({
  setting: st,
  doc,
  hash,
  onClose,
  reload,
  shape,
}: {
  setting: Setting;
  doc: SettingsDoc;
  hash: string;
  onClose: () => void;
  reload: () => unknown;
  shape?: SchemaField;
}) {
  const { t } = useUI();
  const ops = useOps();
  const toast = useToast();
  const titleOf = useSettingText();
  const { title, desc } = titleOf(st.key);
  const target = settingTarget(st, doc.multi);
  const [at, setAt] = useState(target.at);
  const [text, setText] = useState(() => settingText(st, target.at));
  const withForm = !!shape && hasForm(shape);
  const [mode, setMode] = useState<Mode>(() => (withForm && formFirst(shape!) && readTree(text).tree ? "form" : "yaml"));
  const [broken, setBroken] = useState(0);
  const waiting = mode === "form" && broken > 0;
  const touched = text !== settingText(st, at);
  const action = t("admin.ops.set.edit_named", { name: title });
  const change = { key: st.key, at, yaml: text, hash };
  const check = useLiveCheck(touched && !waiting ? change : undefined, action);
  const saving = useAsyncAction();
  const canSave = touched && !waiting && savable(check.result);
  const err = saving.err ?? check.err;
  const save = () =>
    saving.run(() => ops.saveSetting(change), {
      action,
      then: async (r) => {
        toast(t(r.restart_required ? "admin.ops.set.saved_restart" : "admin.ops.set.saved", { key: title }));
        onClose();
        await reload();
      },
    });
  return (
    <>
      <div className="flex flex-col gap-1 border-b border-border-subtle px-5 pt-5 pb-4 pe-12">
        <SheetTitle className="text-base">{title}</SheetTitle>
        <SheetDescription className="text-[0.8125rem]">{desc || st.key}</SheetDescription>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <code className="font-mono text-xs text-muted-foreground" dir="ltr">{st.key}</code>
          {st.restart && <Badge tone="warning">{t("admin.ops.set.restart")}</Badge>}
        </div>
      </div>
      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
        {(target.choose || withForm) && (
          <div className="flex flex-wrap items-start justify-between gap-3">
            {target.choose ? (
              <div className="flex flex-col gap-1">
                <FilterChips<"top" | "realm">
                  label={t("admin.ops.set.at")}
                  value={at}
                  onChange={(v) => {
                    setAt(v);
                    setText(settingText(st, v));
                  }}
                  options={[
                    { value: "realm", label: t("admin.ops.set.at.realm_named", { realm: doc.realm }) },
                    { value: "top", label: t("admin.ops.set.at.top") },
                  ]}
                />
                <p className="m-0 text-xs text-muted-foreground">{t(at === "realm" ? "admin.ops.set.at.realm_body" : "admin.ops.set.at.top_body", { realm: doc.realm })}</p>
              </div>
            ) : (
              <span />
            )}
            {withForm && (
              <FilterChips<Mode>
                label={t("admin.ops.set.mode")}
                value={mode}
                onChange={setMode}
                options={[
                  { value: "form", label: t("admin.ops.set.mode.form") },
                  { value: "yaml", label: t("admin.ops.set.mode.yaml") },
                ]}
              />
            )}
          </div>
        )}
        {mode === "form" && shape ? (
          <SettingForm
            key={at}
            name={st.key}
            schema={shape}
            text={text}
            onText={setText}
            effective={st.effective}
            problems={check.result?.problems}
            settingTitle={(k) => titleOf(k).title}
            onBroken={setBroken}
          />
        ) : (
          <Field
            label={t("admin.ops.set.edit_label", { key: st.key })}
            hint={t("admin.ops.set.edit_hint", { key: st.key, redacted })}
            value={text}
            onChange={setText}
            rows={Math.min(24, Math.max(6, text.split("\n").length + 1))}
            mono
            autoFocus
          />
        )}
      </div>
      <div className="flex flex-col gap-3 border-t border-border-subtle bg-background px-5 py-4">
        {waiting ? (
          <p className="m-0 flex items-center gap-2 text-[0.8125rem] text-danger-foreground" role="status">
            <Icon name="alert" size={16} />
            {t("admin.ops.set.form.fix_first")}
          </p>
        ) : (
          touched && <CheckStatus check={check} />
        )}
        <ActionError err={err} onRetry={isStale(err) ? () => reload() : saving.err ? undefined : check.retry} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            {t("admin.cancel")}
          </Button>
          <Button variant="primary" busy={saving.busy} disabled={!canSave} onClick={save}>
            {t("admin.save")}
          </Button>
        </div>
      </div>
    </>
  );
}
