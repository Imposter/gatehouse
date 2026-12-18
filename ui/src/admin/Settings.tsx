import { useMemo, useState } from "react";
import { useUI } from "../App";
import { useOps } from "./api/ops";
import { useConsole, useRoute, usePage } from "./context";
import { Badge, Button, Checkbox, EmptyState, Facts, Icon, ListToolbar, PageHeader, Panel, Pending, SectionNav, Tabs, activeTab, useCopy, useFormat, useLoad, type TabItem } from "./components";
import {
  factMatches,
  flatFacts,
  itemName,
  parseYaml,
  redactedCount,
  sectionOfKey,
  settingsSections,
  topLevelBlocks,
  type SettingFact,
  type YamlMap,
  type YamlValue,
} from "./opsMath";
import { link } from "./route";
import "./pages/ops.css";

/** One part of a section: the settings of a key, or of one item of a list (an upstream). */
interface Group {
  key: string;
  title?: string;
  facts: SettingFact[];
}

interface Section {
  id: string;
  /** Every top-level key it holds, for the heading. */
  keys: string[];
  yaml: string;
  groups: Group[];
}

/** Reads the YAML into the view's sections: settings that are set, as facts, and the YAML they come from. */
function sectionsOf(doc: string, skipOff: boolean): Section[] {
  const byId = new Map<string, Section>();
  for (const b of topLevelBlocks(doc)) {
    const id = sectionOfKey(b.key);
    let s = byId.get(id);
    if (!s) byId.set(id, (s = { id, keys: [], yaml: "", groups: [] }));
    s.keys.push(b.key);
    s.yaml += (s.yaml ? "\n" : "") + b.yaml;
    const parsed = parseYaml(b.yaml);
    const v: YamlValue = typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as YamlMap)[b.key] ?? "" : "";
    if (Array.isArray(v) && v.some((x) => typeof x === "object" && !Array.isArray(x))) {
      v.forEach((item, i) => {
        if (typeof item !== "object" || Array.isArray(item)) return;
        s!.groups.push({ key: `${b.key}.${i}`, title: `${b.key}: ${itemName(item, i)}`, facts: flatFacts(item, "", skipOff) });
      });
    } else {
      const facts = flatFacts(v, b.key, skipOff);
      if (facts.length) s.groups.push({ key: b.key, facts });
    }
  }
  const order = [...settingsSections.map((s) => s.id), "other"];
  return order.map((id) => byId.get(id)).filter((s): s is Section => !!s);
}

/** Settings: the redacted effective configuration, by section, as facts with the YAML beside; read-only. */
export function Settings() {
  const { t } = useUI();
  const ops = useOps();
  const route = useRoute();
  const { session } = useConsole();
  usePage({ title: t("admin.nav.settings") });
  const { data, err, reload } = useLoad(() => ops.settings());
  const tabs: TabItem[] = [
    { id: "sections", label: t("admin.ops.set.tab_sections") },
    { id: "yaml", label: t("admin.ops.set.tab_yaml") },
  ];
  const tab = activeTab(tabs, route.id);
  const realm = data?.realm || session.realm;
  return (
    <>
      <PageHeader title={t("admin.nav.settings")} subtitle={t("admin.ops.set.subtitle")} />
      <div className="gh-admin-ops-banner" role="note">
        <Icon name="lock" size={16} />
        <strong>{t("admin.ops.set.readonly")}</strong>
        <span>{t("admin.ops.set.readonly_body")}</span>
        <span className="gh-admin-grow" />
        {realm && <span className="gh-admin-muted">{t("admin.ops.set.realm", { realm })}</span>}
      </div>
      <Tabs label={t("admin.ops.set.tabs")} tabs={tabs} current={route.id} base={["settings"]} />
      {!data ? <Pending err={err} onRetry={reload} /> : tab === "yaml" ? <RawYaml yaml={data.yaml} /> : <Sections yaml={data.yaml} />}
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

function RawYaml({ yaml }: { yaml: string }) {
  const { t } = useUI();
  return (
    <Panel title={t("admin.ops.set.tab_yaml")} actions={<CopyYaml yaml={yaml} />}>
      <pre className="gh-admin-code" tabIndex={0} aria-label={t("admin.ops.set.tab_yaml")}>
        {yaml}
      </pre>
    </Panel>
  );
}

function sectionLabel(t: (k: string) => string, id: string) {
  return t(`admin.ops.set.section.${id}`);
}

function Sections({ yaml }: { yaml: string }) {
  const { t } = useUI();
  const f = useFormat();
  const [q, setQ] = useState("");
  const [showOff, setShowOff] = useState(false);
  const all = useMemo(() => sectionsOf(yaml, !showOff), [yaml, showOff]);
  const secrets = redactedCount(yaml);
  const shown = all
    .map((s) => ({ ...s, groups: s.groups.map((g) => ({ ...g, facts: g.facts.filter((f) => factMatches(f, q)) })).filter((g) => g.facts.length > 0 || (q && g.title?.toLowerCase().includes(q.toLowerCase()))) }))
    .filter((s) => !q || s.groups.length > 0);
  return (
    <div className="gh-admin-ops-settings">
      <SectionNav label={t("admin.ops.set.sections")} sections={shown.map((s) => ({ id: `set-${s.id}`, label: sectionLabel(t, s.id) }))} />
      <div className="gh-admin-ops-settings-main">
        <ListToolbar
          search={{ label: t("admin.ops.set.search"), placeholder: t("admin.ops.set.search_placeholder"), value: q, onChange: setQ }}
          count={all.length}
          noun="sections"
          note={secrets ? f.count(secrets, "secrets_redacted") : undefined}
        >
          <Checkbox label={t("admin.ops.set.show_off")} checked={showOff} onChange={setShowOff} />
          <CopyYaml yaml={yaml} />
        </ListToolbar>
        {shown.length === 0 && <EmptyState title={t("admin.ops.set.no_match")} action={<Button onClick={() => setQ("")}>{t("admin.ops.set.clear_search")}</Button>} />}
        {shown.map((s) => (
          <Panel key={s.id} id={`set-${s.id}`} title={sectionLabel(t, s.id)} note={s.keys.length <= 3 ? <code>{s.keys.map((k) => k + ":").join(" ")}</code> : undefined}>
            {(s.id === "clients" || s.id === "resources") && (
              <p className="gh-admin-ops-note">
                <Icon name="info" size={16} />
                {t(s.id === "clients" ? "admin.ops.set.clients_note" : "admin.ops.set.resources_note")}
                <a href={link(s.id)}>{t(s.id === "clients" ? "admin.ops.set.open_clients" : "admin.ops.set.open_resources")}</a>
              </p>
            )}
            {s.groups.length === 0 && <p className="gh-admin-muted">{t("admin.ops.set.all_default")}</p>}
            {s.groups.map((g) => (
              <div key={g.key} className="gh-admin-ops-item">
                {g.title && <h3>{g.title}</h3>}
                <div className="gh-admin-ops-facts">
                  <Facts items={g.facts.map((f) => ({ label: f.path, value: f.secret ? <Badge tone="neutral">{t("admin.ops.set.redacted")}</Badge> : f.value }))} />
                </div>
              </div>
            ))}
            <details className="gh-admin-ops-yaml">
              <summary>{t("admin.ops.set.show_yaml")}</summary>
              <pre className="gh-admin-code">{s.yaml}</pre>
            </details>
          </Panel>
        ))}
      </div>
    </div>
  );
}
