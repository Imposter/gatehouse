import { useUI } from "../../App";
import { ApiError } from "../../api";
import { Spinner } from "@/components/ui/spinner";
import { errorCode } from "../../ui";
import { signIn } from "../context";
import { buttonClass } from "./basics";
import { Icon } from "./Icon";

/** Whether an error asks for a fresh sign-in (reauth_required, mfa_required) and says where. */
export function reauthOf(err: unknown): { url: string; mfa: boolean } | undefined {
  if (err instanceof ApiError && err.loginUrl && (err.code === "reauth_required" || err.code === "mfa_required")) {
    return { url: err.loginUrl, mfa: err.code === "mfa_required" };
  }
  return undefined;
}

/**
 * An action's error, inline by the control that caused it (errors never toast): what went
 * wrong in the user's language as a sentence, the API's own explanation under it in small
 * mono text, a retry, and a "Sign in again" when the action needs a fresh sign-in. Renders
 * nothing without an error.
 */
export function ActionError({ err, onRetry }: { err: unknown; onRetry?: () => void }) {
  const { t } = useUI();
  if (!err) return null;
  const code = errorCode(err);
  const text = t(`error.${code}`);
  const desc = err instanceof ApiError ? err.description : undefined;
  const reauth = reauthOf(err);
  return (
    <div data-gh="action-error" className="gh-admin-error flex items-start gap-2.5 rounded-xl border border-destructive/25 bg-danger px-3.5 py-3 text-danger-foreground" role="alert">
      <Icon name="alert" className="mt-0.5" />
      <div className="flex min-w-0 flex-1 flex-col gap-2">
        <p className="m-0 font-medium">{text.startsWith("error.") ? t("error.server_error") : text}</p>
        {desc && <p className="m-0 font-mono text-xs break-words whitespace-pre-wrap opacity-90">{desc}</p>}
        {(reauth || onRetry) && (
          <div className="flex flex-wrap gap-2">
            {reauth && (
              <button type="button" className={buttonClass("danger", true, "border-current bg-transparent text-danger-foreground hover:bg-card/40")} onClick={() => signIn(reauth.url)}>
                {t("admin.reauth.sign_in")}
              </button>
            )}
            {onRetry && (
              <button type="button" className={buttonClass("secondary", true)} onClick={onRetry}>
                {t("admin.retry")}
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

/** A view's loading line, or its load error with a retry, while its data isn't there. */
export function Pending({ err, onRetry }: { err: unknown; onRetry?: () => void }) {
  const { t } = useUI();
  return err ? (
    <ActionError err={err} onRetry={onRetry} />
  ) : (
    <p className="m-0 flex items-center gap-2 py-4 text-muted-foreground" aria-live="polite">
      <Spinner aria-hidden="true" role="presentation" aria-label={undefined} />
      {t("loading")}
    </p>
  );
}
