import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { useOps, type Setting, type SettingPreview, type SettingsDoc } from "./api/ops";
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
  RadioCards,
  SectionNav,
  useAsyncAction,
  useCopy,
  useFormat,
  useLoad,
  useToast,
  type Tone,
} from "./components";
import { diffLineKind, redacted, redactedCount, sectionOfKey, settingOrigin, settingsSections, settingTarget, settingText, type SettingOrigin } from "./opsMath";
import { link } from "./route";
import { CodeBlock } from "./pages/opsParts";
import { formFirst, hasForm, type SchemaField } from "./settingsForm";
import { readTree, SettingForm } from "./SettingForm";
import { TestSendButton, testKindOf } from "./TestSend";
import { errorCode } from "../ui";
import { cn } from "@/lib/utils";

/** One section of the view: its settings, in the view's order. */
interface Section {
  id: string;
  settings: Setting[];
}

/** Groups the settings into the view's sections, in the view's order. */
function sectionsOf(settings: Setting[]): Section[] {
  const byId = new Map<string, Section>();
  for (const st of settings) {
    const id = sectionOfKey(st.key);
    let sec = byId.get(id);
    if (!sec) byId.set(id, (sec = { id, settings: [] }));
    sec.settings.push(st);
  }
  const order = [...settingsSections.map((x) => x.id), "other"];
  return order.map((id) => byId.get(id)).filter((x): x is Section => !!x);
}

/**
 * Settings: each top-level setting of the realm, where its value comes from (the realm's
 * entry, every realm's, the defaults), and for admins, a change to the config file with a
 * diff before it's saved.
 */
export function Settings() {
  const { t } = useUI();
  const ops = useOps();
  const { session, can } = useConsole();
  usePage({ title: t("admin.nav.settings") });
  const { data, err, reload } = useLoad(() => ops.settings());
  // The settings' shapes, for the forms (without them, the editor is the YAML alone).
  const schema = useLoad(() => ops.settingsSchema().catch(() => ({ settings: [] })));
  const shapes = useMemo(() => new Map((schema.data?.settings ?? []).map((f) => [f.name ?? "", f])), [schema.data]);
  const realm = data?.realm || session.realm;
  const editable = !!data?.editable && can("admin");
  return (
    <>
      <PageHeader title={t("admin.nav.settings")} subtitle={t("admin.ops.set.subtitle")} />
      {data && (
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-xl bg-neutral px-4 py-3 text-sm text-neutral-foreground" role="note">
          <Icon name={editable ? "info" : "lock"} size={16} />
          <strong className="font-semibold">{t(editable ? "admin.ops.set.editable" : "admin.ops.set.readonly")}</strong>
          <span>{t(editable ? "admin.ops.set.editable_body" : data.editable ? "admin.ops.set.admins_only" : "admin.ops.set.readonly_body")}</span>
          <span className="min-w-0 flex-1" />
          {realm && <span className="text-[0.8125rem]">{t("admin.ops.set.realm", { realm })}</span>}
        </div>
      )}
      {!data ? <Pending err={err} onRetry={reload} /> : <Sections doc={data} editable={editable} reload={reload} shapes={shapes} />}
    </>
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
  const [q, setQ] = useState("");
  // ?setting=<key> (the Features page's links) opens at that setting's row, among all of
  // them when it's only at its default.
  const want = useRoute().query.setting;
  const wantDefault = !!want && doc.settings.some((st) => st.key === want && st.source === "default");
  const [shownFilter, setShown] = useState<Shown>(wantDefault ? "all" : "set");
  useEffect(() => {
    if (!want) return;
    if (wantDefault) setShown("all");
    setQ("");
    const id = requestAnimationFrame(() => document.getElementById(`setting-${want}`)?.scrollIntoView({ block: "start" }));
    return () => cancelAnimationFrame(id);
  }, [want, wantDefault]);
  const all = useMemo(() => sectionsOf(doc.settings), [doc.settings]);
  const secrets = redactedCount(doc.yaml);
  const label = (id: string) => t(`admin.ops.set.section.${id}`);
  const needle = q.trim().toLowerCase();
  const isSet = (st: Setting) => st.source !== "default";
  const matches = (st: Setting, sec: string) =>
    !needle || st.key.includes(needle) || label(sec).toLowerCase().includes(needle) || [st.realm_yaml, st.top_yaml, st.effective].some((y) => y?.toLowerCase().includes(needle));
  const shown = all
    .map((sec) => ({ ...sec, settings: sec.settings.filter((st) => (shownFilter === "all" || isSet(st)) && matches(st, sec.id)) }))
    .filter((sec) => sec.settings.length > 0);
  const count = shown.reduce((n, sec) => n + sec.settings.length, 0);
  const setCount = doc.settings.filter(isSet).length;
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
          <Panel key={sec.id} id={`set-${sec.id}`} title={label(sec.id)}>
            <ul className="m-0 flex list-none flex-col gap-3 p-0">
              {sec.settings.map((st) => (
                <SettingRow key={st.key} setting={st} doc={doc} editable={editable} q={needle} reload={reload} shape={shapes.get(st.key)} />
              ))}
            </ul>
          </Panel>
        ))}
      </div>
    </div>
  );
}

const originTone: Record<SettingOrigin, Tone> = { realm: "primary", inherited: "neutral", server: "info", file: "neutral", default: "neutral" };

/** One setting: its key, where its value comes from, the file's text and the effective value; Edit for admins. */
function SettingRow({
  setting: st,
  doc,
  editable,
  q,
  reload,
  shape,
}: {
  setting: Setting;
  doc: SettingsDoc;
  editable: boolean;
  q: string;
  reload: () => unknown;
  shape?: SchemaField;
}) {
  const { t } = useUI();
  const { can } = useConsole();
  const [editing, setEditing] = useState(false);
  const origin = settingOrigin(st, doc.multi);
  // A provider that's set up can be tried: a message sent now, with its answer.
  const testKind = st.source !== "default" && can("admin") ? testKindOf[st.key] : undefined;
  const own = st.source === "realm" ? st.realm_yaml : st.source === "top" ? st.top_yaml : undefined;
  const elsewhere = st.locked === "elsewhere" && (st.key === "clients" || st.key === "resources" || st.key === "roles");
  return (
    <li className="flex min-w-0 flex-col gap-2.5 rounded-lg border border-border-subtle px-3.5 py-3" id={`setting-${st.key}`}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
        <code className="font-mono text-sm font-semibold text-foreground">{st.key}</code>
        <Badge tone={originTone[origin]}>{t(`admin.ops.set.origin.${origin}`)}</Badge>
        {st.restart && <Badge tone="warning">{t("admin.ops.set.restart")}</Badge>}
        <span className="min-w-0 flex-1" />
        {testKind && !editing && <TestSendButton kind={testKind} />}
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
          doc.hash &&
          !editing && (
            <Button small onClick={() => setEditing(true)}>
              {t("admin.ops.set.edit")}
            </Button>
          )
        )}
      </div>
      {editing && doc.hash ? (
        <SettingEditor setting={st} doc={doc} hash={doc.hash} onClose={() => setEditing(false)} reload={reload} shape={shape} />
      ) : (
        <>
          {own !== undefined ? (
            <CodeBlock label={t("admin.ops.set.yaml_of", { section: st.key })}>
              <YamlText yaml={own.replace(/\n$/, "")} q={q} />
            </CodeBlock>
          ) : (
            <p className="m-0 text-[0.8125rem] text-muted-foreground">{t("admin.ops.set.not_set")}</p>
          )}
          {st.source === "realm" && st.top_yaml && (
            <Details summary={t("admin.ops.set.overrides")}>
              <CodeBlock label={t("admin.ops.set.overrides")}>
                <YamlText yaml={st.top_yaml.replace(/\n$/, "")} q={q} />
              </CodeBlock>
            </Details>
          )}
          {st.effective && (
            <Details summary={t("admin.ops.set.effective")}>
              <CodeBlock label={t("admin.ops.set.effective")}>
                <YamlText yaml={st.effective.replace(/\n$/, "")} q={q} />
              </CodeBlock>
            </Details>
          )}
        </>
      )}
    </li>
  );
}

function Details({ summary, children }: { summary: string; children: ReactNode }) {
  return (
    <details className="group">
      <summary className="cursor-pointer text-[0.8125rem] font-medium text-muted-foreground select-none hover:text-foreground">{summary}</summary>
      <div className="mt-2">{children}</div>
    </details>
  );
}

type Mode = "form" | "yaml";

/**
 * The editor of one setting: its YAML at the level the change goes to (this realm or every
 * realm), as a form made from the setting's shape or as the YAML itself, Preview for the
 * file's diff (and whether the server would load it), then Save. The form writes the YAML,
 * so Preview and Save are the same either way.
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
  const target = settingTarget(st, doc.multi);
  const [at, setAt] = useState(target.at);
  const [text, setText] = useState(() => settingText(st, target.at));
  const withForm = !!shape && hasForm(shape);
  const [mode, setMode] = useState<Mode>(() => (withForm && formFirst(shape!) && readTree(text).tree ? "form" : "yaml"));
  const [preview, setPreview] = useState<{ text: string; at: string; result: SettingPreview }>();
  const [broken, setBroken] = useState(0);
  const waiting = mode === "form" && broken > 0;
  const previewing = useAsyncAction();
  const saving = useAsyncAction();
  const change = { key: st.key, at, yaml: text, hash };
  const current = preview && preview.text === text && preview.at === at ? preview.result : undefined;
  const canSave = !!current && current.diff !== "" && !current.problem && !waiting;
  const err = saving.err ?? previewing.err;
  return (
    <div className="flex flex-col gap-3.5">
      {target.choose && (
        <RadioCards<"top" | "realm">
          legend={t("admin.ops.set.at")}
          value={at}
          onChange={(v) => {
            setAt(v);
            setText(settingText(st, v));
          }}
          options={[
            { value: "realm", label: t("admin.ops.set.at.realm"), description: t("admin.ops.set.at.realm_body", { realm: doc.realm }) },
            { value: "top", label: t("admin.ops.set.at.top"), description: t("admin.ops.set.at.top_body") },
          ]}
        />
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
      {mode === "form" && shape ? (
        <SettingForm key={at} name={st.key} schema={shape} text={text} onText={setText} effective={st.effective} onBroken={setBroken} />
      ) : (
        <Field
          label={t("admin.ops.set.edit_label", { key: st.key })}
          hint={t("admin.ops.set.edit_hint", { key: st.key, redacted })}
          value={text}
          onChange={setText}
          rows={Math.min(24, Math.max(4, text.split("\n").length + 1))}
          mono
          autoFocus
        />
      )}
      {current && (
        <div className="flex flex-col gap-2">
          {current.diff ? (
            <>
              <p className="m-0 text-sm font-semibold text-foreground">{t("admin.ops.set.diff")}</p>
              <DiffBlock diff={current.diff} label={t("admin.ops.set.diff")} />
            </>
          ) : (
            <p className="m-0 text-sm text-muted-foreground">{t("admin.ops.set.no_change")}</p>
          )}
          {current.problem && (
            <div className="flex flex-col gap-1 rounded-md bg-danger px-3 py-2 text-danger-foreground" role="alert">
              <p className="m-0 text-sm font-medium">{t("admin.ops.set.problem")}</p>
              <p className="m-0 font-mono text-xs break-words whitespace-pre-wrap">{current.problem}</p>
            </div>
          )}
          {current.restart && !current.problem && current.diff && (
            <p className="m-0 flex items-center gap-2 rounded-md bg-warning px-3 py-2 text-[0.8125rem] text-warning-foreground">
              <Icon name="warning" size={16} />
              {t("admin.ops.set.restart_note")}
            </p>
          )}
        </div>
      )}
      <ActionError err={err} onRetry={isStale(err) ? () => reload() : undefined} />
      {waiting && (
        <p className="m-0 flex items-center gap-2 text-[0.8125rem] text-danger-foreground" role="status">
          <Icon name="alert" size={16} />
          {t("admin.ops.set.form.fix_first")}
        </p>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="ghost" onClick={onClose}>
          {t("admin.cancel")}
        </Button>
        <Button
          busy={previewing.busy}
          disabled={waiting}
          onClick={() => {
            saving.clear();
            const sent = { text, at };
            previewing.run(() => ops.previewSetting(change), { action: t("admin.ops.set.edit_label", { key: st.key }), then: (result) => setPreview({ ...sent, result }) });
          }}
        >
          {t("admin.ops.set.preview")}
        </Button>
        <Button
          variant="primary"
          busy={saving.busy}
          disabled={!canSave}
          onClick={() =>
            saving.run(() => ops.saveSetting(change), {
              action: t("admin.ops.set.edit_label", { key: st.key }),
              then: async (r) => {
                toast(t(r.restart_required ? "admin.ops.set.saved_restart" : "admin.ops.set.saved", { key: st.key }));
                onClose();
                await reload();
              },
            })
          }
        >
          {t("admin.save")}
        </Button>
      </div>
    </div>
  );
}

const isStale = (err: unknown) => !!err && errorCode(err) === "stale";

const diffClass = { add: "bg-success text-success-foreground", remove: "bg-danger text-danger-foreground", hunk: "text-info-foreground", file: "text-muted-foreground", context: "" };

/** A unified diff, its added and removed lines tinted. */
function DiffBlock({ diff, label }: { diff: string; label: string }) {
  const lines = diff.replace(/\n$/, "").split("\n");
  return (
    <CodeBlock label={label} className="px-0">
      {lines.map((line, i) => (
        <span key={i} className={cn("block px-3.5", diffClass[diffLineKind(line)])}>
          {line || " "}
        </span>
      ))}
    </CodeBlock>
  );
}
