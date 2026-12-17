import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { signIn } from "../context";
import { typedMatches } from "../typed";
import { ActionError } from "./ActionError";
import { Button } from "./basics";
import { Icon, type IconName } from "./Icon";
import { SecretOnce } from "./Secret";
import { useAsyncAction } from "./hooks";

// Dialogs on the native <dialog> (showModal): the browser traps focus and makes the rest
// of the page inert. Focus starts on the safe choice, Esc and the backdrop close, and focus
// goes back where it was. Every dialog has a title (aria-labelledby).

export type DialogTone = "danger" | "accent" | "warning" | "info";

const toneIcon: Record<DialogTone, IconName> = { danger: "warning", accent: "lock", warning: "key", info: "eye" };

/**
 * A modal dialog. open/onClose control it (Esc, the close button and the backdrop call
 * onClose). The body mounts while open, so its state starts fresh each time. footer holds
 * the buttons, safe choice first: it gets focus unless an element has data-autofocus.
 */
export function Dialog({
  open,
  onClose,
  title,
  tone,
  children,
  footer,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  /** The icon and its tint beside the title. */
  tone?: DialogTone;
  children?: ReactNode;
  footer?: ReactNode;
}) {
  const { t } = useUI();
  const ref = useRef<HTMLDialogElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      d.showModal();
      const first = d.querySelector<HTMLElement>("[data-autofocus]") ?? d.querySelector<HTMLElement>(".gh-admin-dialog-foot button:not(:disabled)");
      first?.focus();
    } else if (!open && d.open) {
      d.close();
    }
  }, [open]);
  // Back to the control that opened it, when it closes or goes away.
  useEffect(() => {
    const d = ref.current;
    const restore = () => opener.current?.isConnected && opener.current.focus();
    d?.addEventListener("close", restore);
    return () => {
      d?.removeEventListener("close", restore);
      if (d?.open) restore();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className="gh-admin-dialog"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => e.target === ref.current && onClose()}
    >
      {open && (
        <div className="gh-admin-dialog-box">
          <div className="gh-admin-dialog-head">
            {tone && (
              <span className={`gh-admin-dialog-icon gh-admin-tone-${tone}`}>
                <Icon name={toneIcon[tone]} />
              </span>
            )}
            <h2 id={titleId}>{title}</h2>
            <button type="button" className="gh-admin-iconbutton" aria-label={t("admin.close")} onClick={onClose}>
              <Icon name="close" size={16} />
            </button>
          </div>
          <div className="gh-admin-dialog-body">{children}</div>
          {footer && <div className="gh-admin-dialog-foot">{footer}</div>}
        </div>
      )}
    </dialog>
  );
}

interface ConfirmProps {
  open: boolean;
  onClose: () => void;
  /** Names the target: "Disable Dana Ortiz?". */
  title: ReactNode;
  /** What happens, in a sentence. */
  body?: ReactNode;
  /** What follows from it, one item each. */
  consequences?: ReactNode[];
  confirmLabel: string;
  cancelLabel?: string;
  /** The action. The dialog shows its errors inside and closes when it succeeds. */
  onConfirm: () => Promise<unknown>;
  /** A toast once it succeeds. */
  success?: string;
}

function Consequences({ items }: { items?: ReactNode[] }) {
  if (!items?.length) return null;
  return (
    <ul className="gh-admin-consequences">
      {items.map((c, i) => (
        <li key={i}>{c}</li>
      ))}
    </ul>
  );
}

/**
 * Asks before a reversible change that breaks something (disable, revoke, reset): the target
 * in the title, what follows, and a danger-outline confirm. primary: a non-destructive
 * confirm (primary button, accent icon) instead.
 */
export function ConfirmDialog(props: ConfirmProps & { primary?: boolean }) {
  return <Dialog open={props.open} onClose={props.onClose} title={props.title} tone={props.primary ? "accent" : "danger"}>{props.open && <ConfirmBody {...props} />}</Dialog>;
}

function ConfirmBody({ onClose, body, consequences, confirmLabel, cancelLabel, onConfirm, success, primary }: ConfirmProps & { primary?: boolean }) {
  const { t } = useUI();
  const act = useAsyncAction();
  return (
    <>
      {body && <p>{body}</p>}
      <Consequences items={consequences} />
      <ActionError err={act.err} />
      <div className="gh-admin-dialog-foot">
        <Button variant="ghost" onClick={onClose}>
          {cancelLabel ?? t("admin.cancel")}
        </Button>
        <Button variant={primary ? "primary" : "danger"} busy={act.busy} onClick={() => act.run(onConfirm, { success, then: onClose, inline: true })}>
          {confirmLabel}
        </Button>
      </div>
    </>
  );
}

/**
 * Asks before what can't be undone (deletes): the confirm (danger-solid) turns on only once
 * the user has typed `expected` (the target's ID or name) exactly.
 */
export function TypedConfirmDialog(props: ConfirmProps & { expected: string }) {
  return (
    <Dialog open={props.open} onClose={props.onClose} title={props.title} tone="danger">
      {props.open && <TypedBody {...props} />}
    </Dialog>
  );
}

function TypedBody({ onClose, body, consequences, confirmLabel, cancelLabel, onConfirm, success, expected }: ConfirmProps & { expected: string }) {
  const { t } = useUI();
  const act = useAsyncAction();
  const [typed, setTyped] = useState("");
  const id = useId();
  const ok = typedMatches(typed, expected);
  return (
    <form
      className="gh-admin-typed"
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) act.run(onConfirm, { success, then: onClose, inline: true });
      }}
    >
      {body && <p>{body}</p>}
      <Consequences items={consequences} />
      <div className="gh-admin-field">
        <label htmlFor={id}>
          {t("admin.confirm.typed", { name: "\u0000" })
            .split("\u0000")
            .map((part, i) => (i === 0 ? part : [<code key={i}>{expected}</code>, part]))}
        </label>
        <input
          id={id}
          className="gh-input"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          aria-describedby={id + "-hint"}
        />
        <span id={id + "-hint"} className="gh-admin-hint">
          {t("admin.confirm.typed_hint")}
        </span>
      </div>
      <ActionError err={act.err} />
      <div className="gh-admin-dialog-foot">
        <Button variant="ghost" onClick={onClose}>
          {cancelLabel ?? t("admin.cancel")}
        </Button>
        <Button type="submit" variant="danger-solid" disabled={!ok} busy={act.busy}>
          {confirmLabel}
        </Button>
      </div>
    </form>
  );
}

/**
 * "Confirm it's you": the action needs a recent sign-in (or one with a second factor, mfa).
 * Sign in again goes to `url` and comes back to this view (signIn). action names what was
 * attempted, for the explanation.
 */
export function ReauthDialog({ open, onClose, url, mfa, action }: { open: boolean; onClose: () => void; url: string; mfa?: boolean; action?: string }) {
  const { t } = useUI();
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={t("admin.reauth.title")}
      tone="accent"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("admin.not_now")}
          </Button>
          <Button variant="primary" onClick={() => signIn(url)}>
            {t("admin.reauth.sign_in")}
          </Button>
        </>
      }
    >
      <p>{mfa ? t("admin.reauth.mfa_body") : action ? t("admin.reauth.body", { action }) : t("admin.reauth.body_plain")}</p>
      <p className="gh-admin-muted">{t("admin.reauth.after")}</p>
    </Dialog>
  );
}

interface ReauthRequest {
  url: string;
  mfa?: boolean;
  action?: string;
}

const ReauthContext = createContext<(r: ReauthRequest) => void>(() => {});

/** Opens the "Confirm it's you" dialog: useReauth()({ url, mfa, action }). useAsyncAction calls it for you. */
export const useReauth = () => useContext(ReauthContext);

/** Hosts the one ReauthDialog the console's actions share. */
export function ReauthProvider({ children }: { children: ReactNode }) {
  const [req, setReq] = useState<ReauthRequest>();
  const ask = useCallback((r: ReauthRequest) => setReq(r), []);
  return (
    <ReauthContext.Provider value={ask}>
      {children}
      <ReauthDialog open={!!req} onClose={() => setReq(undefined)} url={req?.url ?? ""} mfa={req?.mfa} action={req?.action} />
    </ReauthContext.Provider>
  );
}

/**
 * A new secret, once: the warning panel with Copy, and Done once "I've saved it" is ticked.
 * body says what changed ("The old secret stops working now").
 */
export function SecretDialog({ open, onClose, title, body, secret }: { open: boolean; onClose: () => void; title: ReactNode; body?: ReactNode; secret: string }) {
  return (
    <Dialog open={open} onClose={onClose} title={title} tone="warning">
      {open && <SecretBody body={body} secret={secret} onClose={onClose} />}
    </Dialog>
  );
}

function SecretBody({ body, secret, onClose }: { body?: ReactNode; secret: string; onClose: () => void }) {
  const { t } = useUI();
  const [saved, setSaved] = useState(false);
  return (
    <>
      {body && <p>{body}</p>}
      <SecretOnce value={secret} saved={saved} onSavedChange={setSaved} autoFocus />
      <div className="gh-admin-dialog-foot">
        <Button variant="primary" disabled={!saved} onClick={onClose}>
          {t("admin.done")}
        </Button>
      </div>
    </>
  );
}
