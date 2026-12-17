import { useId, useState } from "react";
import { useUI } from "../../App";
import { Icon } from "./Icon";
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
    <div className="gh-admin-secret" role="group" aria-labelledby={id}>
      <strong id={id}>{warning ?? t("admin.secret.warning")}</strong>
      <div className="gh-admin-copyrow">
        <code className="gh-admin-secret-value" tabIndex={0}>
          {value}
        </code>
        <button type="button" className="gh-button gh-button-primary" onClick={() => copy(value)} data-autofocus={autoFocus || undefined}>
          <Icon name="copy" size={16} />
          {t("admin.copy")}
        </button>
      </div>
      {onSavedChange && (
        <label className="gh-admin-check">
          <input type="checkbox" checked={!!saved} onChange={(e) => onSavedChange(e.target.checked)} />
          <span>{t("admin.secret.saved")}</span>
        </label>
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
    <div className="gh-admin-field">
      <label htmlFor={id} className={hideLabel ? "gh-admin-sr" : undefined}>
        {label}
      </label>
      <div className="gh-admin-copyrow">
        <input id={id} className="gh-input gh-admin-mono" readOnly value={value} onFocus={(e) => e.target.select()} aria-describedby={hint ? id + "-hint" : undefined} />
        <button
          type="button"
          className="gh-button gh-admin-iconbutton-boxed"
          aria-label={t("admin.copy_named", { name: label })}
          onClick={async () => setDone(await copy(value, label))}
          onBlur={() => setDone(false)}
        >
          <Icon name={done ? "check" : "copy"} size={16} />
        </button>
      </div>
      {hint && (
        <span id={id + "-hint"} className="gh-admin-hint">
          {hint}
        </span>
      )}
    </div>
  );
}
