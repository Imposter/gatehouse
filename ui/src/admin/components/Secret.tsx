import { useId, useState } from "react";
import { useUI } from "../../App";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import { Button, IconButton } from "./basics";
import { Hint } from "./Fields";
import { useToast } from "./Toast";

/** Copies text, and says so in a toast. Resolves false when the browser refuses. */
export function useCopy() {
  const { t } = useUI();
  const toast = useToast();
  return async (text: string, what?: string) => {
    try {
      await navigator.clipboard.writeText(text);
      toast(what ? t("admin.copied_named", { name: what }) : t("admin.copied"));
      return true;
    } catch {
      return false;
    }
  };
}

/**
 * A secret shown once (a client secret, a reset link): the warning, the value with Copy,
 * and an "I've saved it" box (saved/onSavedChange) that callers can make Done wait for.
 */
export function SecretOnce({
  value,
  saved,
  onSavedChange,
  warning,
  autoFocus,
}: {
  value: string;
  saved?: boolean;
  onSavedChange?: (v: boolean) => void;
  /** Replaces "Copy this secret now. It won't be shown again." */
  warning?: string;
  autoFocus?: boolean;
}) {
  const { t } = useUI();
  const copy = useCopy();
  const id = useId();
  return (
    <div className="flex flex-col gap-2.5" role="group" aria-labelledby={id}>
      <div className="flex flex-col gap-2 rounded-xl border border-border-strong bg-warning p-3.5">
        <strong id={id} className="font-semibold text-warning-foreground">
          {warning ?? t("admin.secret.warning")}
        </strong>
        <div className="flex items-stretch gap-2">
          <code tabIndex={0} className="flex min-w-0 flex-1 items-center rounded-md border border-border-strong bg-card px-3 py-2 font-mono text-[0.8125rem] break-all text-foreground select-all outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50">
            {value}
          </code>
          <Button variant="primary" icon="copy" onClick={() => copy(value)} data-autofocus={autoFocus || undefined}>
            {t("admin.copy")}
          </Button>
        </div>
      </div>
      {onSavedChange && (
        <div className="flex items-center gap-2.5">
          <Checkbox id={id + "-saved"} checked={!!saved} onCheckedChange={(v) => onSavedChange(v === true)} />
          <Label htmlFor={id + "-saved"} className="font-normal text-foreground">
            {t("admin.secret.saved")}
          </Label>
        </div>
      )}
    </div>
  );
}

/** A read-only value with a Copy button (an ID, a URL); label names it for screen readers too. */
export function CopyField({ label, value, hideLabel, hint }: { label: string; value: string; hideLabel?: boolean; hint?: string }) {
  const { t } = useUI();
  const copy = useCopy();
  const id = useId();
  const [done, setDone] = useState(false);
  return (
    <div className="gh-admin-field flex min-w-0 flex-col gap-1.5">
      <Label htmlFor={id} className={cn("text-sm font-semibold", hideLabel && "sr-only")}>
        {label}
      </Label>
      <div className="flex items-stretch gap-2">
        <Input id={id} className="min-w-0 flex-1 bg-muted font-mono text-[0.8125rem]" readOnly value={value} onFocus={(e) => e.target.select()} aria-describedby={hint ? id + "-hint" : undefined} />
        <IconButton outline icon={done ? "check" : "copy"} label={t("admin.copy_named", { name: label })} onClick={async () => setDone(await copy(value, label))} onBlur={() => setDone(false)} />
      </div>
      {hint && <Hint id={id + "-hint"}>{hint}</Hint>}
    </div>
  );
}
