import { useEffect, useId, useState } from "react";
import { useUI } from "../App";
import { useOps, type Feature, type FeaturesDoc, type Setting, type SettingChange, type SettingsDoc } from "./api/ops";
import { useConsole, usePage, useRoute } from "./context";
import { ActionError, Badge, Button, Dialog, EmptyState, FilterChips, Icon, ListToolbar, PageHeader, Panel, Pending, SectionNav, useAsyncAction, useLoad, useToast } from "./components";
import { featureChange } from "./featureYaml";
import { link, linkWith } from "./route";
import { CheckStatus, isStale, savable, useLiveCheck } from "./ChangeCheck";
import { EditNote } from "./Settings";
import { Switch } from "@/components/ui/switch";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";

const groups: Feature["group"][] = ["sign_in", "security", "protocols", "integrations", "operations"];

/** The settings with pages of their own: a feature read from them links there. */
const ownPage = ["clients", "resources", "roles"];

/** A pending change: the feature, the value its field gets, and the change to the file. */
interface PendingChange {
  feature: Feature;
  value: string;
  on: boolean;
  change: SettingChange;
}

/**
 * Features: what is on for the realm, grouped, with where each comes from; for admins with
 * a config file to change, a switch that changes the setting behind it (a diff of the file
 * first).
 */
export function Features() {
  const { t } = useUI();
  const ops = useOps();
  const { session, can } = useConsole();
  usePage({ title: t("admin.nav.features") });
  const { data, err, reload } = useLoad(() => Promise.all([ops.features(), ops.settings()]));
  const [pending, setPending] = useState<PendingChange>();
  const [buildErr, setBuildErr] = useState<unknown>();
  const settings = data?.[1];
  const editable = !!settings?.editable && !!settings.hash && can("admin");
  const realm = settings?.realm || session.realm;
  const change = (f: Feature, value: string, on: boolean) => {
    const st = settings?.settings.find((s) => s.key === f.toggle!.key);
    if (!st || !settings?.hash) return;
    try {
      setBuildErr(undefined);
      setPending({ feature: f, value, on, change: { ...featureChange(st, settings.multi, f.toggle!.path, value), hash: settings.hash } });
    } catch (e) {
      setBuildErr(e);
    }
  };
  return (
    <>
      <PageHeader title={t("admin.nav.features")} subtitle={t("admin.features.subtitle")} />
      {settings && <EditNote editable={editable} doc={settings} realm={realm} body="admin.features.editable_body" />}
      {buildErr ? <ActionError err={buildErr} /> : null}
      {!data ? <Pending err={err} onRetry={reload} /> : <Groups doc={data[0]} settings={data[1]} editable={editable} onChange={change} />}
      {pending && settings && (
        <ChangeDialog
          pending={pending}
          settings={settings}
          onClose={() => setPending(undefined)}
          reload={async () => {
            await reload();
          }}
        />
      )}
    </>
  );
}

type Shown = "all" | "on" | "off";

function Groups({ doc, settings, editable, onChange }: { doc: FeaturesDoc; settings: SettingsDoc; editable: boolean; onChange: (f: Feature, value: string, on: boolean) => void }) {
  const { t } = useUI();
  const byKey = new Map(settings.settings.map((s) => [s.key, s]));
  const [q, setQ] = useState("");
  const [shown, setShown] = useState<Shown>("all");
  // ?feature=<id> opens at that feature.
  const want = useRoute().query.feature;
  useEffect(() => {
    if (!want) return;
    const id = requestAnimationFrame(() => document.querySelector(`[data-feature="${CSS.escape(want)}"]`)?.scrollIntoView({ block: "center" }));
    return () => cancelAnimationFrame(id);
  }, [want]);
  const needle = q.trim().toLowerCase();
  const matches = (f: Feature) =>
    (shown === "all" || f.on === (shown === "on")) &&
    (!needle || [t(`admin.features.${f.id}`), t(`admin.features.${f.id}.desc`), f.path].some((x) => x.toLowerCase().includes(needle)));
  const visible = groups.map((g) => ({ g, fs: doc.features.filter((f) => f.group === g && matches(f)) })).filter((x) => x.fs.length > 0);
  const on = doc.features.filter((f) => f.on).length;
  return (
    <div className="grid grid-cols-1 items-start gap-6 md:grid-cols-[11.5rem_minmax(0,1fr)]">
      <SectionNav label={t("admin.features.sections")} sections={visible.map(({ g }) => ({ id: `features-${g}`, label: t(`admin.features.group.${g}`) }))} />
      <div className="flex min-w-0 flex-col gap-4">
        <ListToolbar
          search={{ label: t("admin.features.search"), placeholder: t("admin.features.search_placeholder"), value: q, onChange: setQ }}
          count={visible.reduce((n, x) => n + x.fs.length, 0)}
          noun="features"
        />
        <FilterChips<Shown>
          label={t("admin.ops.set.filter")}
          value={shown}
          onChange={setShown}
          options={[
            { value: "all", label: t("admin.features.filter.all"), count: doc.features.length },
            { value: "on", label: t("admin.features.on"), count: on },
            { value: "off", label: t("admin.features.off"), count: doc.features.length - on },
          ]}
        />
        {visible.length === 0 && (
          <EmptyState
            title={t("admin.features.no_match")}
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
        {visible.map(({ g, fs }) => {
          const all = doc.features.filter((f) => f.group === g);
          return (
            <Panel key={g} id={`features-${g}`} title={t(`admin.features.group.${g}`)} note={t("admin.features.on_count", { on: String(all.filter((f) => f.on).length), all: String(all.length) })} flush>
              <ul className="m-0 flex list-none flex-col divide-y divide-border-subtle p-0">
                {fs.map((f) => (
                  <FeatureRow key={f.id} feature={f} setting={byKey.get(f.key)} multi={settings.multi} editable={editable} onChange={onChange} highlight={f.id === want} />
                ))}
              </ul>
            </Panel>
          );
        })}
      </div>
    </div>
  );
}

/** One feature: its name and what it does, what it still needs, its switch (or whether it's on), and a link to its setting. */
function FeatureRow({
  feature: f,
  setting,
  multi,
  editable,
  onChange,
  highlight,
}: {
  feature: Feature;
  setting?: Setting;
  multi: boolean;
  editable: boolean;
  onChange: (f: Feature, value: string, on: boolean) => void;
  highlight: boolean;
}) {
  const { t } = useUI();
  const id = useId();
  const name = t(`admin.features.${f.id}`);
  const control = editable && f.toggle && setting && !setting.locked;
  const unmet = (f.requires ?? []).filter((r) => !r.met);
  const realmOwn = multi && setting?.source === "realm";
  const href = ownPage.includes(f.key) ? link(f.key) : linkWith({ setting: f.key }, "settings");
  return (
    <li className={highlight ? "flex min-w-0 items-start gap-4 bg-primary/5 px-4 py-3" : "flex min-w-0 items-start gap-4 px-4 py-3"} data-feature={f.id}>
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <label htmlFor={control && !f.toggle!.options ? id : undefined} id={id + "-l"} className="text-sm font-semibold text-foreground">
            {name}
          </label>
          {realmOwn && <Badge tone="primary">{t("admin.ops.set.origin.realm")}</Badge>}
        </div>
        <p id={id + "-d"} className="m-0 text-[0.8125rem] text-muted-foreground">
          {t(`admin.features.${f.id}.desc`)}
        </p>
        {(unmet.length > 0 || (setting?.restart && control)) && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            {unmet.map((r) => (
              <a key={r.id} href={linkWith({ setting: r.key }, "settings")} className="no-underline">
                <Badge tone="warning">{t(`admin.features.requires.${r.id}`)}</Badge>
              </a>
            ))}
            {setting?.restart && control && <Badge tone="warning">{t("admin.ops.set.restart")}</Badge>}
          </div>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-3 pt-0.5">
        {control && f.toggle!.options ? (
          <NativeSelect className="w-auto" aria-labelledby={id + "-l"} value={f.value} onChange={(e) => onChange(f, e.target.value, e.target.value !== f.toggle!.off)}>
            {f.toggle!.options.map((o) => (
              <NativeSelectOption key={o} value={o}>
                {t(`admin.features.${f.id}.${o}`)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        ) : control ? (
          <Switch id={id} checked={f.on} aria-labelledby={id + "-l"} aria-describedby={id + "-d"} onCheckedChange={(v) => onChange(f, v ? f.toggle!.on : f.toggle!.off, v)} />
        ) : (
          <span className={f.on ? "text-[0.8125rem] font-medium text-success-foreground" : "text-[0.8125rem] text-muted-foreground"}>
            {f.value ? t(`admin.features.${f.id}.${f.value}`) : t(f.on ? "admin.features.on" : "admin.features.off")}
          </span>
        )}
        <a href={href} className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground" title={t("admin.features.open_setting_named", { path: f.path })} aria-label={t("admin.features.open_setting_named", { path: f.path })}>
          <Icon name="settings" size={16} />
        </a>
      </div>
    </li>
  );
}

/** The confirmation of a switch: what changes and where, the server's check of it (the file's diff behind a disclosure), then Save. */
function ChangeDialog({ pending: p, settings, onClose, reload }: { pending: PendingChange; settings: SettingsDoc; onClose: () => void; reload: () => Promise<void> }) {
  const { t } = useUI();
  const ops = useOps();
  const toast = useToast();
  const saving = useAsyncAction();
  const name = t(`admin.features.${p.feature.id}`);
  const action = p.feature.toggle?.options ? t("admin.features.set_to", { name, value: t(`admin.features.${p.feature.id}.${p.value}`) }) : t(p.on ? "admin.features.turn_on" : "admin.features.turn_off", { name });
  const check = useLiveCheck(p.change, action);
  const err = saving.err ?? check.err;
  const where = p.change.at === "realm" ? t("admin.features.at.realm", { realm: settings.realm }) : settings.multi ? t("admin.features.at.top_multi") : t("admin.features.at.top");
  return (
    <Dialog
      open
      onClose={onClose}
      title={action}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("admin.cancel")}
          </Button>
          <Button
            variant="primary"
            busy={saving.busy}
            disabled={!savable(check.result)}
            onClick={() =>
              saving.run(() => ops.saveSetting(p.change), {
                action,
                then: async (r) => {
                  toast(t(r.restart_required ? "admin.ops.set.saved_restart" : "admin.features.saved", { name }));
                  onClose();
                  await reload();
                },
              })
            }
          >
            {t(p.feature.toggle?.options ? "admin.save" : p.on ? "admin.features.turn_on_short" : "admin.features.turn_off_short")}
          </Button>
        </>
      }
    >
      <p className="m-0 text-sm">{where}</p>
      <CheckStatus check={check} />
      <ActionError
        err={err}
        onRetry={
          isStale(err)
            ? () => {
                onClose();
                reload();
              }
            : saving.err
              ? undefined
              : check.retry
        }
      />
    </Dialog>
  );
}
