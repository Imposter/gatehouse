import { useEffect, useRef, useState } from "react";
import { useUI } from "../App";
import { useOps, type SettingChange, type SettingPreview } from "./api/ops";
import { useAsyncAction, Icon } from "./components";
import { diffLineKind } from "./opsMath";
import { CodeBlock } from "./pages/opsParts";
import { errorCode } from "../ui";
import { cn } from "@/lib/utils";
import { problemPath, problemText } from "./settingsWords";

// A change to the config file, checked as it's made: the server's preview (the file's diff,
// and whether it would load the file) for the latest text, a moment after the last keystroke,
// so Save is one step. The Settings editor and the Features switches share it.

/** How long after the last change the check runs. */
const settle = 400;

/** The check of the latest change: its result once the server answers, or its error. */
export interface LiveCheck {
  result?: SettingPreview;
  err?: unknown;
  checking: boolean;
  /** Checks the same change again (after an error). */
  retry: () => void;
}

/** Checks each change a moment after it's made; undefined checks nothing. */
export function useLiveCheck(change: SettingChange | undefined, action: string): LiveCheck {
  const ops = useOps();
  const run = useAsyncAction();
  const sig = change ? JSON.stringify(change) : "";
  const [done, setDone] = useState<{ sig: string; result: SettingPreview }>();
  const [tries, setTries] = useState(0);
  const latest = useRef(sig);
  latest.current = sig;
  useEffect(() => {
    if (!change) return;
    run.clear();
    const id = setTimeout(() => {
      const sent = sig;
      run.run(() => ops.previewSetting(change), {
        action,
        then: (result) => {
          if (latest.current === sent) setDone({ sig: sent, result });
        },
      });
    }, settle);
    return () => clearTimeout(id);
    // The change is compared by its text: a new object with the same fields is the same change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sig, tries]);
  const result = done?.sig === sig ? done.result : undefined;
  return { result, err: result ? undefined : run.err, checking: !!change && !result && !run.err, retry: () => setTries((n) => n + 1) };
}

export const isStale = (err: unknown) => !!err && errorCode(err) === "stale";

/** Whether a checked change can be saved: it changes the file and the server would load it. */
export const savable = (r: SettingPreview | undefined) => !!r && r.diff !== "" && !r.problem;

const diffClass = { add: "bg-success text-success-foreground", remove: "bg-danger text-danger-foreground", hunk: "text-info-foreground", file: "text-muted-foreground", context: "" };

/** A unified diff, its added and removed lines tinted. */
export function DiffBlock({ diff, label, className }: { diff: string; label: string; className?: string }) {
  const lines = diff.replace(/\n$/, "").split("\n");
  return (
    <CodeBlock label={label} className={cn("px-0", className)}>
      {lines.map((line, i) => (
        <span key={i} className={cn("block px-3.5", diffClass[diffLineKind(line)])}>
          {line || " "}
        </span>
      ))}
    </CodeBlock>
  );
}

/**
 * What the check says, in a line: checking, unchanged, the server's problem with it, or
 * ready (with a restart note where one is needed), and the file's diff behind a disclosure.
 * quiet leaves out "unchanged" (an editor that hasn't been touched yet).
 */
export function CheckStatus({ check, quiet, openDiff }: { check: LiveCheck; quiet?: boolean; openDiff?: boolean }) {
  const { t } = useUI();
  const r = check.result;
  if (check.checking)
    return (
      <p className="m-0 flex items-center gap-2 text-[0.8125rem] text-muted-foreground" role="status">
        <Icon name="spinner" size={14} className="animate-spin" />
        {t("admin.ops.set.checking")}
      </p>
    );
  if (!r) return null;
  if (r.diff === "") return quiet ? null : <p className="m-0 text-[0.8125rem] text-muted-foreground" role="status">{t("admin.ops.set.no_change")}</p>;
  return (
    <div className="flex flex-col gap-2" role="status">
      {r.problem ? (
        <div className="flex flex-col gap-1 rounded-md bg-danger px-3 py-2 text-danger-foreground" role="alert">
          <p className="m-0 flex items-center gap-2 text-sm font-medium">
            <Icon name="alert" size={16} />
            {t("admin.ops.set.problem")}
          </p>
          {r.problems?.length ? (
            <ul className="m-0 flex list-none flex-col gap-1 p-0 text-[0.8125rem]">
              {r.problems.map((p, i) => (
                <li key={i}>
                  {p.path.length > 0 && (
                    <code className="font-mono text-xs" dir="ltr">
                      {problemPath(p)}
                    </code>
                  )}
                  {p.path.length > 0 && " "}
                  {problemText(t, p)}
                  {p.realm && <span className="opacity-80"> · {t("admin.ops.set.problem.realm", { realm: p.realm })}</span>}
                </li>
              ))}
            </ul>
          ) : (
            <p className="m-0 font-mono text-xs break-words whitespace-pre-wrap">{r.problem}</p>
          )}
        </div>
      ) : r.restart ? (
        <p className="m-0 flex items-center gap-2 rounded-md bg-warning px-3 py-2 text-[0.8125rem] text-warning-foreground">
          <Icon name="warning" size={16} />
          {t("admin.ops.set.restart_note")}
        </p>
      ) : (
        <p className="m-0 flex items-center gap-2 text-[0.8125rem] text-success-foreground">
          <Icon name="check" size={16} />
          {t("admin.ops.set.check_ok")}
        </p>
      )}
      <details className="group" open={openDiff}>
        <summary className="cursor-pointer text-[0.8125rem] font-medium text-muted-foreground select-none hover:text-foreground">{t("admin.ops.set.show_diff")}</summary>
        <DiffBlock diff={r.diff} label={t("admin.ops.set.diff")} className="mt-2 max-h-72" />
      </details>
    </div>
  );
}
