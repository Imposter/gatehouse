import { useState, type FormEvent, type ReactNode } from "react";
import { ApiError, type PasswordPolicy } from "./api";
import { useUI } from "./App";
import { passkeyErrorCode } from "./passkeyError";
import type { Strings } from "./strings";

/** Shared form pieces. All styling is class-based (the CSP forbids inline styles). */

export function errorCode(e: unknown): string {
  if (e instanceof ApiError) return e.code;
  return passkeyErrorCode(e) ?? "server_error";
}

export function Alert({ code, kind = "error" }: { code?: string; kind?: "error" | "info" }) {
  const { t } = useUI();
  if (!code) return null;
  const text = kind === "error" ? t(`error.${code}`) : t(code);
  return (
    <p className={kind === "error" ? "gh-alert gh-alert-error" : "gh-alert gh-alert-info"} role={kind === "error" ? "alert" : "status"}>
      {text.startsWith("error.") ? t("error.server_error") : text}
    </p>
  );
}

export function Field(props: {
  label: string;
  type?: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete?: string;
  hint?: string;
  autoFocus?: boolean;
  inputMode?: "numeric" | "text" | "email";
  minLength?: number;
  maxLength?: number;
  required?: boolean;
}) {
  const id = "f-" + props.label.replace(/\W+/g, "-").toLowerCase();
  return (
    <div className="gh-field">
      <label htmlFor={id}>{props.label}</label>
      <input
        id={id}
        className="gh-input"
        type={props.type ?? "text"}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        autoComplete={props.autoComplete}
        autoFocus={props.autoFocus}
        inputMode={props.inputMode}
        minLength={props.minLength}
        maxLength={props.maxLength}
        required={props.required ?? true}
        aria-describedby={props.hint ? id + "-hint" : undefined}
      />
      {props.hint && (
        <p id={id + "-hint"} className="gh-muted gh-small">
          {props.hint}
        </p>
      )}
    </div>
  );
}

/** A form whose submit handler is async; it disables itself while busy and shows errors. */
export function Form({
  onSubmit,
  children,
  submit,
  secondary,
  danger,
}: {
  danger?: boolean;
  onSubmit: () => Promise<void>;
  children: ReactNode;
  submit: string;
  secondary?: ReactNode;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  async function handle(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(undefined);
    try {
      await onSubmit();
    } catch (x) {
      setErr(errorCode(x));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="gh-form" onSubmit={handle} noValidate={false}>
      <Alert code={err} />
      {children}
      <div className="gh-actions">
        {secondary}
        <button className={danger ? "gh-button gh-button-danger" : "gh-button gh-button-primary"} type="submit" disabled={busy}>
          {submit}
        </button>
      </div>
    </form>
  );
}

/** The hint under a new-password field: what the policy asks for, in plain words. */
export function passwordHint(t: Strings, p: PasswordPolicy): string {
  const parts = [t("password.hint", { n: String(p.min_length) })];
  if (p.require_classes) parts.push(t("password.hint_classes", { n: String(p.require_classes) }));
  parts.push(t(p.breach_check ? "password.hint_breach" : "password.hint_common"));
  return parts.join(" ");
}

/** A key, for passkey buttons. Decorative: the button's text says what it does. */
export function KeyIcon() {
  return (
    <svg className="gh-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="8" cy="15" r="4" />
      <path d="M10.8 12.2 20 3M16 7l3 3M14 9l2 2" />
    </svg>
  );
}
