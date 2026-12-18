import { useUI } from "../../App";
import { ApiError } from "../../api";
import { errorCode } from "../../ui";
import { signIn } from "../context";

/** Whether an error asks for a fresh sign-in (reauth_required, mfa_required) and says where. */
export function reauthOf(err: unknown): { url: string; mfa: boolean } | undefined {
  if (err instanceof ApiError && err.loginUrl && (err.code === "reauth_required" || err.code === "mfa_required")) {
    return { url: err.loginUrl, mfa: err.code === "mfa_required" };
  }
  return undefined;
}

/**
 * An action's error, inline by the control that caused it (errors never toast): what went
 * wrong in the user's language, the API's own explanation, a retry, and a "Sign in again"
 * when the action needs a fresh sign-in. Renders nothing without an error.
 */
export function ActionError({ err, onRetry }: { err: unknown; onRetry?: () => void }) {
  const { t } = useUI();
  if (!err) return null;
  const code = errorCode(err);
  const text = t(`error.${code}`);
  const desc = err instanceof ApiError ? err.description : undefined;
  const reauth = reauthOf(err);
  return (
    <div className="gh-admin-error" role="alert">
      <p>{text.startsWith("error.") ? t("error.server_error") : text}</p>
      {desc && <p className="gh-admin-mono gh-admin-error-desc">{desc}</p>}
      {(reauth || onRetry) && (
        <div className="gh-admin-error-actions">
          {reauth && (
            <button type="button" className="gh-button gh-button-small gh-admin-button-danger" onClick={() => signIn(reauth.url)}>
              {t("admin.reauth.sign_in")}
            </button>
          )}
          {onRetry && (
            <button type="button" className="gh-button gh-button-small gh-admin-button-ghost" onClick={onRetry}>
              {t("admin.retry")}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

/** A view's loading line, or its load error with a retry, while its data isn't there. */
export function Pending({ err, onRetry }: { err: unknown; onRetry?: () => void }) {
  const { t } = useUI();
  return err ? (
    <ActionError err={err} onRetry={onRetry} />
  ) : (
    <p className="gh-admin-loading" aria-live="polite">
      {t("loading")}
    </p>
  );
}
