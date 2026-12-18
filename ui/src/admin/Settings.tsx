import { useMemo, useState, type ReactNode } from "react";
import { useUI } from "../App";
import { useOps } from "./api/ops";
import { useConsole, usePage } from "./context";
import { Button, EmptyState, Icon, ListToolbar, PageHeader, Panel, Pending, SectionNav, useCopy, useFormat, useLoad } from "./components";
import { redacted, redactedCount, sectionOfKey, settingsSections, topLevelBlocks } from "./opsMath";
import { link } from "./route";
import { CodeBlock } from "./pages/opsParts";

/** One section of the file: the top-level keys it holds and their YAML, as the server wrote it. */
interface Section {
  id: string;
  keys: string[];
  yaml: string;
}

/** Splits the YAML into the view's sections, in the view's order. */
function sectionsOf(doc: string): Section[] {
  const byId = new Map<string, Section>();
  for (const b of topLevelBlocks(doc)) {
    const id = sectionOfKey(b.key);
    let s = byId.get(id);
    if (!s) byId.set(id, (s = { id, keys: [], yaml: "" }));
    s.keys.push(b.key);
    s.yaml += (s.yaml ? "\n" : "") + b.yaml;
  }
  const order = [...settingsSections.map((s) => s.id), "other"];
  return order.map((id) => byId.get(id)).filter((s): s is Section => !!s);
}

/** Settings: the redacted effective configuration, by section, as the YAML file it is; read-only. */
export function Settings() {
  const { t } = useUI();
  const ops = useOps();
  const { session } = useConsole();
  usePage({ title: t("admin.nav.settings") });
  const { data, err, reload } = useLoad(() => ops.settings());
  const realm = data?.realm || session.realm;
  return (
    <>
      <PageHeader title={t("admin.nav.settings")} subtitle={t("admin.ops.set.subtitle")} />
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-xl bg-neutral px-4 py-3 text-sm text-neutral-foreground" role="note">
        <Icon name="lock" size={16} />
        <strong className="font-semibold">{t("admin.ops.set.readonly")}</strong>
        <span>{t("admin.ops.set.readonly_body")}</span>
        <span className="min-w-0 flex-1" />
        {realm && <span className="text-[0.8125rem]">{t("admin.ops.set.realm", { realm })}</span>}
      </div>
      {!data ? <Pending err={err} onRetry={reload} /> : <Sections yaml={data.yaml} />}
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

function Sections({ yaml }: { yaml: string }) {
  const { t } = useUI();
  const f = useFormat();
  const [q, setQ] = useState("");
  const all = useMemo(() => sectionsOf(yaml), [yaml]);
  const secrets = redactedCount(yaml);
  const label = (id: string) => t(`admin.ops.set.section.${id}`);
  const needle = q.trim().toLowerCase();
  const shown = needle ? all.filter((s) => s.yaml.toLowerCase().includes(needle) || label(s.id).toLowerCase().includes(needle)) : all;
  return (
    <div className="grid grid-cols-1 items-start gap-6 md:grid-cols-[11.5rem_minmax(0,1fr)]">
      <SectionNav label={t("admin.ops.set.sections")} sections={shown.map((s) => ({ id: `set-${s.id}`, label: label(s.id) }))} />
      <div className="flex min-w-0 flex-col gap-4">
        <ListToolbar
          search={{ label: t("admin.ops.set.search"), placeholder: t("admin.ops.set.search_placeholder"), value: q, onChange: setQ }}
          count={needle ? shown.length : all.length}
          noun="sections"
          note={secrets ? f.count(secrets, "secrets_redacted") : undefined}
        >
          <CopyYaml yaml={yaml} />
        </ListToolbar>
        {shown.length === 0 && <EmptyState title={t("admin.ops.set.no_match")} action={<Button onClick={() => setQ("")}>{t("admin.ops.set.clear_search")}</Button>} />}
        {shown.map((s) => (
          <Panel
            key={s.id}
            id={`set-${s.id}`}
            title={label(s.id)}
            note={s.keys.length <= 3 ? <code className="font-mono text-xs">{s.keys.map((k) => k + ":").join(" ")}</code> : undefined}
          >
            {(s.id === "clients" || s.id === "resources") && (
              <p className="m-0 flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md bg-info px-3 py-2 text-[0.8125rem] text-info-foreground">
                <Icon name="info" size={16} />
                <span>{t(s.id === "clients" ? "admin.ops.set.clients_note" : "admin.ops.set.resources_note")}</span>
                <a href={link(s.id)} className="font-semibold text-info-foreground">
                  {t(s.id === "clients" ? "admin.ops.set.open_clients" : "admin.ops.set.open_resources")}
                </a>
              </p>
            )}
            <CodeBlock label={t("admin.ops.set.yaml_of", { section: label(s.id) })}>
              <YamlText yaml={s.yaml} q={needle} />
            </CodeBlock>
          </Panel>
        ))}
      </div>
    </div>
  );
}
