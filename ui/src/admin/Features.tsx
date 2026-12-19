import { useEffect, useId, useState } from "react";
import { useUI } from "../App";
import { useOps, type Feature, type FeaturesDoc, type Setting, type SettingChange, type SettingPreview, type SettingsDoc } from "./api/ops";
import { useConsole, usePage } from "./context";
import { ActionError, Badge, Button, Dialog, Icon, PageHeader, Panel, Pending, useAsyncAction, useLoad, useToast, type Tone } from "./components";
import { featureChange } from "./featureYaml";
import { diffLineKind, settingOrigin, type SettingOrigin } from "./opsMath";
import { link } from "./route";
import { CodeBlock } from "./pages/opsParts";
import { errorCode } from "../ui";
import { Switch } from "@/components/ui/switch";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { cn } from "@/lib/utils";

const groups: Feature["group"][] = ["sign_in", "security", "protocols", "integrations", "operations"];

const originTone: Record<SettingOrigin, Tone> = { realm: "primary", inherited: "neutral", server: "info", file: "neutral", default: "neutral" };

/** The settings with pages of their own: a feature read from them links there. */
const ownPage = ["clients", "resources", "roles"];

/** Opens the settings page at a setting's row (once it has rendered). */
function openSetting(key: string) {
  if (ownPage.includes(key)) {
    location.hash = link(key);
    return;
  }
  location.hash = link("settings");
  let tries = 0;
  const look = () => {
    const row = document.getElementById(`setting-${key}`);
    if (row) row.scrollIntoView({ block: "start" });
    else if (++tries < 40) setTimeout(look, 75);
  };
  setTimeout(look, 0);
}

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
      {settings && (
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-xl bg-neutral px-4 py-3 text-sm text-neutral-foreground" role="note">
          <Icon name={editable ? "info" : "lock"} size={16} />
          <strong className="font-semibold">{t(editable ? "admin.ops.set.editable" : "admin.ops.set.readonly")}</strong>
          <span>{t(editable ? "admin.features.editable_body" : settings.editable ? "admin.ops.set.admins_only" : "admin.ops.set.readonly_body")}</span>
          <span className="min-w-0 flex-1" />
          {realm && <span className="text-[0.8125rem]">{t("admin.ops.set.realm", { realm })}</span>}
        </div>
      )}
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

function Groups({ doc, settings, editable, onChange }: { doc: FeaturesDoc; settings: SettingsDoc; editable: boolean; onChange: (f: Feature, value: string, on: boolean) => void }) {
  const { t } = useUI();
  const byKey = new Map(settings.settings.map((s) => [s.key, s]));
  return (
    <div className="flex flex-col gap-4">
      {groups.map((g) => {
        const fs = doc.features.filter((f) => f.group === g);
        if (fs.length === 0) return null;
        const on = fs.filter((f) => f.on).length;
        return (
          <Panel key={g} id={`features-${g}`} title={t(`admin.features.group.${g}`)} note={t("admin.features.on_count", { on: String(on), all: String(fs.length) })}>
            <ul className="m-0 grid list-none grid-cols-1 gap-3 p-0 lg:grid-cols-2">
              {fs.map((f) => (
                <FeatureCard key={f.id} feature={f} setting={byKey.get(f.key)} multi={settings.multi} editable={editable} onChange={onChange} />
              ))}
            </ul>
          </Panel>
        );
      })}
    </div>
  );
}

/** One feature: its name, what it does, on or off, where that comes from, and its switch. */
function FeatureCard({
  feature: f,
  setting,
  multi,
  editable,
  onChange,
}: {
  feature: Feature;
  setting?: Setting;
  multi: boolean;
  editable: boolean;
  onChange: (f: Feature, value: string, on: boolean) => void;
}) {
  const { t } = useUI();
  const id = useId();
  const origin = setting ? settingOrigin(setting, multi) : "default";
  const name = t(`admin.features.${f.id}`);
  const control = editable && f.toggle && setting && !setting.locked;
  const unmet = (f.requires ?? []).filter((r) => !r.met);
  return (
    <li className="flex min-w-0 flex-col gap-2 rounded-lg border border-border-subtle px-3.5 py-3" data-feature={f.id}>
      <div className="flex items-start gap-3">
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <label htmlFor={control ? id : undefined} id={id + "-l"} className="font-semibold text-foreground">
            {name}
          </label>
          <p id={id + "-d"} className="m-0 text-[0.8125rem] text-muted-foreground">
            {t(`admin.features.${f.id}.desc`)}
          </p>
        </div>
        {control && !f.toggle!.options && (
          <Switch
            id={id}
            className="mt-0.5"
            checked={f.on}
            aria-labelledby={id + "-l"}
            aria-describedby={id + "-d"}
            onCheckedChange={(v) => onChange(f, v ? f.toggle!.on : f.toggle!.off, v)}
          />
        )}
      </div>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
        <Badge tone={f.on ? "success" : "neutral"}>{t(f.on ? "admin.features.on" : "admin.features.off")}</Badge>
        {f.value && !control && <Badge>{t(`admin.features.${f.id}.${f.value}`)}</Badge>}
        <Badge tone={originTone[origin]}>{t(`admin.ops.set.origin.${origin}`)}</Badge>
        {setting?.restart && <Badge tone="warning">{t("admin.ops.set.restart")}</Badge>}
        {unmet.map((r) => (
          <Badge key={r.id} tone="warning">
            {t(`admin.features.requires.${r.id}`)}
          </Badge>
        ))}
        <span className="min-w-0 flex-1" />
        <a
          href={ownPage.includes(f.key) ? link(f.key) : link("settings")}
          onClick={(e) => {
            e.preventDefault();
            openSetting(f.key);
          }}
          className="font-mono text-xs text-primary hover:underline"
          title={t("admin.features.open_setting")}
        >
          {f.path}
        </a>
      </div>
      {control && f.toggle!.options && (
        <label className="flex flex-wrap items-center gap-2 text-[0.8125rem]">
          <span className="text-muted-foreground">{t(`admin.features.${f.id}.mode`)}</span>
          <NativeSelect className="w-auto" value={f.value} onChange={(e) => onChange(f, e.target.value, e.target.value !== f.toggle!.off)}>
            {f.toggle!.options.map((o) => (
              <NativeSelectOption key={o} value={o}>
                {t(`admin.features.${f.id}.${o}`)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </label>
      )}
    </li>
  );
}

const isStale = (err: unknown) => !!err && errorCode(err) === "stale";

const diffClass = { add: "bg-success text-success-foreground", remove: "bg-danger text-danger-foreground", hunk: "text-info-foreground", file: "text-muted-foreground", context: "" };

/** The confirmation of a change: the file's diff from a preview, what the server says of it, then Save. */
function ChangeDialog({ pending: p, settings, onClose, reload }: { pending: PendingChange; settings: SettingsDoc; onClose: () => void; reload: () => Promise<void> }) {
  const { t } = useUI();
  const ops = useOps();
  const toast = useToast();
  const previewing = useAsyncAction();
  const saving = useAsyncAction();
  const [preview, setPreview] = useState<SettingPreview>();
  const name = t(`admin.features.${p.feature.id}`);
  const action = p.feature.toggle?.options ? t("admin.features.set_to", { name, value: t(`admin.features.${p.feature.id}.${p.value}`) }) : t(p.on ? "admin.features.turn_on" : "admin.features.turn_off", { name });
  const runPreview = () => previewing.run(() => ops.previewSetting(p.change), { action, then: setPreview });
  useEffect(() => {
    runPreview();
  }, []);
  const err = saving.err ?? previewing.err;
  const canSave = !!preview && preview.diff !== "" && !preview.problem;
  const where = p.change.at === "realm" ? t("admin.features.at.realm", { realm: settings.realm }) : settings.multi ? t("admin.features.at.top_multi") : t("admin.features.at.top");
  return (
    <Dialog
      open
      onClose={onClose}
      title={action}
      tone="accent"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("admin.cancel")}
          </Button>
          <Button
            variant="primary"
            busy={saving.busy}
            disabled={!canSave}
            onClick={() =>
              saving.run(() => ops.saveSetting(p.change), {
                action,
                then: async (r) => {
                  toast(t(r.restart_required ? "admin.ops.set.saved_restart" : "admin.ops.set.saved", { key: p.change.key }));
                  onClose();
                  await reload();
                },
              })
            }
          >
            {t("admin.save")}
          </Button>
        </>
      }
    >
      <p className="m-0 text-sm">{where}</p>
      {previewing.busy && <p className="m-0 text-sm text-muted-foreground">{t("admin.features.previewing")}</p>}
      {preview && (
        <div className="flex flex-col gap-2">
          {preview.diff ? (
            <>
              <p className="m-0 text-sm font-semibold text-foreground">{t("admin.ops.set.diff")}</p>
              <CodeBlock label={t("admin.ops.set.diff")} className="max-h-72 px-0">
                {preview.diff
                  .replace(/\n$/, "")
                  .split("\n")
                  .map((line, i) => (
                    <span key={i} className={cn("block px-3.5", diffClass[diffLineKind(line)])}>
                      {line || " "}
                    </span>
                  ))}
              </CodeBlock>
            </>
          ) : (
            <p className="m-0 text-sm text-muted-foreground">{t("admin.ops.set.no_change")}</p>
          )}
          {preview.problem && (
            <div className="flex flex-col gap-1 rounded-md bg-danger px-3 py-2 text-danger-foreground" role="alert">
              <p className="m-0 text-sm font-medium">{t("admin.ops.set.problem")}</p>
              <p className="m-0 font-mono text-xs break-words whitespace-pre-wrap">{preview.problem}</p>
            </div>
          )}
          {preview.restart && !preview.problem && preview.diff && (
            <p className="m-0 flex items-center gap-2 rounded-md bg-warning px-3 py-2 text-[0.8125rem] text-warning-foreground">
              <Icon name="warning" size={16} />
              {t("admin.ops.set.restart_note")}
            </p>
          )}
        </div>
      )}
      <ActionError
        err={err}
        onRetry={
          isStale(err)
            ? () => {
                onClose();
                reload();
              }
            : !preview
              ? () => runPreview()
              : undefined
        }
      />
    </Dialog>
  );
}
