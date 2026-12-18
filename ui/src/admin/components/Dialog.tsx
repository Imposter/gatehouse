import { createContext, useCallback, useContext, useId, useRef, useState, type ReactNode } from "react";
import { AlertDialog as AlertDialogPrimitive, Dialog as DialogPrimitive } from "radix-ui";
import { useUI } from "../../App";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import { signIn } from "../context";
import { typedMatches } from "../typed";
import { ActionError } from "./ActionError";
import { Button, IconButton } from "./basics";
import { Hint } from "./Fields";
import { Icon, type IconName } from "./Icon";
import { SecretOnce } from "./Secret";
import { useAsyncAction } from "./hooks";

// Dialogs on shadcn's Dialog and AlertDialog (Radix): focus is trapped and the rest of the
// page inert. Focus starts on the safe choice, Esc closes, and focus goes back to the
// control that opened it. Every dialog has a title. Confirms are alert dialogs (a click
// outside doesn't dismiss them); the others close on a click outside too.

export type DialogTone = "danger" | "accent" | "warning" | "info";

const toneIcon: Record<DialogTone, IconName> = { danger: "warning", accent: "lock", warning: "key", info: "eye" };
const toneClass: Record<DialogTone, string> = {
  danger: "bg-danger text-danger-foreground",
  accent: "bg-bg-accent text-primary",
  warning: "bg-warning text-warning-foreground",
  info: "bg-info text-info-foreground",
};

const overlayClass = "fixed inset-0 z-50 bg-black/45 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:animate-in data-[state=open]:fade-in-0";
const contentClass =
  "fixed top-1/2 left-1/2 z-50 flex max-h-[calc(100svh-2rem)] w-[calc(100vw-2rem)] max-w-[28.75rem] -translate-x-1/2 -translate-y-1/2 flex-col overflow-y-auto rounded-2xl border bg-card text-sm text-card-foreground shadow-dialog outline-none duration-200 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95";

/**
 * A dialog's button row: a sunken bar at the bottom, the safe choice first. Put it last in
 * the dialog's body (a Dialog's footer prop does that for you); focus starts on its first
 * enabled button unless an element has data-autofocus.
 */
export function DialogFooter({ children }: { children: ReactNode }) {
  return <div data-dialog-foot className="-mx-5 mt-1.5 -mb-5 flex flex-wrap justify-end gap-2 border-t border-border-subtle bg-surface-sunken px-5 py-3.5">{children}</div>;
}

/** Where focus starts: data-autofocus, else the footer's first enabled button. */
function focusSafe(e: Event, content: HTMLElement | null) {
  const first = content?.querySelector<HTMLElement>("[data-autofocus]") ?? content?.querySelector<HTMLElement>("[data-dialog-foot] button:not(:disabled)");
  if (first) {
    e.preventDefault();
    first.focus();
  }
}

function DialogFrame({
  alert,
  open,
  onClose,
  title,
  tone,
  children,
}: {
  alert?: boolean;
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  tone?: DialogTone;
  children?: ReactNode;
}) {
  const { t } = useUI();
  const P = alert ? AlertDialogPrimitive : DialogPrimitive;
  const content = useRef<HTMLDivElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const bodyId = useId();
  return (
    <P.Root open={open} onOpenChange={(o) => !o && onClose()}>
      <P.Portal>
        <P.Overlay className={overlayClass} />
        <P.Content
          ref={content}
          className={contentClass}
          aria-describedby={undefined}
          onOpenAutoFocus={(e) => {
            // Still the control that opened the dialog: focus comes back to it.
            opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
            focusSafe(e, content.current);
          }}
          onCloseAutoFocus={(e) => {
            e.preventDefault();
            if (opener.current?.isConnected) opener.current.focus();
          }}
        >
          <div className="flex items-start gap-3 px-5 pt-5">
            {tone && (
              <span className={cn("inline-flex size-9 shrink-0 items-center justify-center rounded-full", toneClass[tone])}>
                <Icon name={toneIcon[tone]} size={18} className="size-[18px]" />
              </span>
            )}
            <P.Title className="m-0 min-w-0 flex-1 pt-1 font-heading text-xl leading-snug font-semibold tracking-tight break-words text-foreground">{title}</P.Title>
            <IconButton icon="close" small label={t("admin.close")} onClick={onClose} className="-me-1.5" />
          </div>
          <div id={bodyId} className="flex flex-col gap-3.5 px-5 pt-3 pb-5 text-soft-foreground">
            {children}
          </div>
        </P.Content>
      </P.Portal>
    </P.Root>
  );
}

/**
 * A modal dialog. open/onClose control it (Esc, the close button and a click outside call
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
  return (
    <DialogFrame open={open} onClose={onClose} title={title} tone={tone}>
      {children}
      {footer && <DialogFooter>{footer}</DialogFooter>}
    </DialogFrame>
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
    <ul className="m-0 flex list-disc flex-col gap-1 ps-5">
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
  return (
    <DialogFrame alert open={props.open} onClose={props.onClose} title={props.title} tone={props.primary ? "accent" : "danger"}>
      {props.open && <ConfirmBody {...props} />}
    </DialogFrame>
  );
}

function ConfirmBody({ onClose, body, consequences, confirmLabel, cancelLabel, onConfirm, success, primary }: ConfirmProps & { primary?: boolean }) {
  const { t } = useUI();
  const act = useAsyncAction();
  return (
    <>
      {body && <p className="m-0">{body}</p>}
      <Consequences items={consequences} />
      <ActionError err={act.err} />
      <DialogFooter>
        <Button variant="ghost" onClick={onClose}>
          {cancelLabel ?? t("admin.cancel")}
        </Button>
        <Button variant={primary ? "primary" : "danger"} busy={act.busy} onClick={() => act.run(onConfirm, { success, then: onClose, inline: true })}>
          {confirmLabel}
        </Button>
      </DialogFooter>
    </>
  );
}

/**
 * Asks before what can't be undone (deletes): the confirm (danger-solid) turns on only once
 * the user has typed `expected` (the target's ID or name) exactly.
 */
export function TypedConfirmDialog(props: ConfirmProps & { expected: string }) {
  return (
    <DialogFrame alert open={props.open} onClose={props.onClose} title={props.title} tone="danger">
      {props.open && <TypedBody {...props} />}
    </DialogFrame>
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
      className="flex flex-col gap-3.5"
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) act.run(onConfirm, { success, then: onClose, inline: true });
      }}
    >
      {body && <p className="m-0">{body}</p>}
      <Consequences items={consequences} />
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={id} className="inline font-semibold leading-relaxed text-foreground">
          {t("admin.confirm.typed", { name: "\u0000" })
            .split("\u0000")
            .map((part, i) =>
              i === 0
                ? part
                : [
                    <code key={i} className="rounded bg-neutral px-1.5 py-0.5 font-mono text-[0.8125rem] break-all text-foreground">
                      {expected}
                    </code>,
                    part,
                  ],
            )}
        </Label>
        <Input
          id={id}
          className="bg-input-background font-mono text-[0.8125rem]"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          aria-describedby={id + "-hint"}
        />
        <Hint id={id + "-hint"}>{t("admin.confirm.typed_hint")}</Hint>
      </div>
      <ActionError err={act.err} />
      <DialogFooter>
        <Button variant="ghost" onClick={onClose}>
          {cancelLabel ?? t("admin.cancel")}
        </Button>
        <Button type="submit" variant="danger-solid" disabled={!ok} busy={act.busy}>
          {confirmLabel}
        </Button>
      </DialogFooter>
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
      <p className="m-0">{mfa ? t("admin.reauth.mfa_body") : action ? t("admin.reauth.body", { action }) : t("admin.reauth.body_plain")}</p>
      <p className="m-0 text-muted-foreground">{t("admin.reauth.after")}</p>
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
    <DialogFrame alert open={open} onClose={onClose} title={title} tone="warning">
      {open && <SecretBody body={body} secret={secret} onClose={onClose} />}
    </DialogFrame>
  );
}

function SecretBody({ body, secret, onClose }: { body?: ReactNode; secret: string; onClose: () => void }) {
  const { t } = useUI();
  const [saved, setSaved] = useState(false);
  return (
    <>
      {body && <p className="m-0">{body}</p>}
      <SecretOnce value={secret} saved={saved} onSavedChange={setSaved} autoFocus />
      <DialogFooter>
        <Button variant="primary" disabled={!saved} onClick={onClose}>
          {t("admin.done")}
        </Button>
      </DialogFooter>
    </>
  );
}
