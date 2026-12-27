import { useId, type ComponentProps, type ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { useUI } from "../App";
import { Btn } from "../ui";
import { cn } from "@/lib/utils";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";

/** The account page's building blocks: titled groups of rows, and the dialog a row opens. */

/** A part of a view: its heading (and a line under it, and a link beside it), then its content. */
export function Group({ title, help, aside, children, id }: { title: string; help?: string; aside?: ReactNode; children: ReactNode; id?: string }) {
  const own = useId();
  return (
    <section id={id} aria-labelledby={own} className="gh-section flex flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-1">
        <div>
          <h2 id={own} className="text-lg leading-snug font-semibold tracking-[-0.01em]">
            {title}
          </h2>
          {help && <p className="gh-muted text-sm text-muted-foreground">{help}</p>}
        </div>
        {aside}
      </div>
      {children}
    </section>
  );
}

/** A card of rows. */
export function Rows({ children }: { children: ReactNode }) {
  return <ul className="gh-list flex flex-col divide-y divide-border rounded-xl border border-border bg-card shadow-panel">{children}</ul>;
}

/** The square at a row's start: an icon, or an app's initial. */
export function RowIcon({ icon: Icon, text }: { icon?: LucideIcon; text?: string }) {
  return (
    <span className="gh-row-icon inline-flex size-10 shrink-0 items-center justify-center rounded-lg bg-neutral font-semibold text-neutral-foreground" aria-hidden="true">
      {Icon ? <Icon className="size-5" strokeWidth={1.75} /> : text}
    </span>
  );
}

/**
 * One thing and what can be done with it. `label` puts a small name over the title, for a
 * field and its value.
 */
export function Row({
  icon,
  label,
  title,
  pills,
  meta,
  actions,
  children,
}: {
  icon?: ReactNode;
  label?: string;
  title: ReactNode;
  pills?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <li className="px-4 py-3 sm:px-5">
      <div className="flex min-h-11 flex-wrap items-center gap-x-3.5 gap-y-2">
        {icon}
        <div className="min-w-0 flex-1 basis-40">
          {label && <div className="text-[0.8125rem] text-muted-foreground">{label}</div>}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="gh-strong min-w-0 font-medium break-words">{title}</span>
            {pills}
          </div>
          {meta && <div className="text-sm text-muted-foreground">{meta}</div>}
        </div>
        {actions && <div className="gh-actions ms-auto flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </li>
  );
}

/** Row buttons are 36px, and 44px where fingers press them. */
export const rowButton = "h-9 px-3.5 pointer-coarse:h-11";

/** A row's button. `of` names the row, for someone who hears the button alone; `add` colours one that sets something up. */
export function RowBtn({ of, add, children, className, ...props }: Omit<ComponentProps<typeof Btn>, "aria-label"> & { of: string; add?: boolean }) {
  return (
    <Btn type="button" small aria-label={`${String(children)}: ${of}`} className={cn(rowButton, add && "text-primary", className)} {...props}>
      {children}
    </Btn>
  );
}

/** Text joined with a dot. */
export function dots(...parts: (ReactNode | false | null | undefined)[]): ReactNode {
  const shown = parts.filter((p) => p !== false && p !== null && p !== undefined && p !== "");
  return shown.map((p, i) => (
    <span key={i}>
      {i > 0 && <span aria-hidden="true"> · </span>}
      {p}
    </span>
  ));
}

/**
 * The dialog a row's button opens, for a form. Its buttons are the form's own; `keep` keeps
 * it open when the user clicks beside it (codes that are shown once).
 */
export function FormDialog({ title, body, onClose, children, keep }: { title: string; body?: string; onClose: () => void; children: ReactNode; keep?: boolean }) {
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        showCloseButton={false}
        className="max-h-[calc(100svh-2rem)] gap-5 overflow-y-auto rounded-2xl bg-card shadow-dialog sm:max-w-lg"
        onPointerDownOutside={(e) => keep && e.preventDefault()}
        onEscapeKeyDown={(e) => keep && e.preventDefault()}
        {...(body ? {} : { "aria-describedby": undefined })}
      >
        <div className="flex flex-col gap-1">
          <DialogTitle className="font-heading text-xl leading-tight">{title}</DialogTitle>
          {body && <DialogDescription>{body}</DialogDescription>}
        </div>
        {children}
      </DialogContent>
    </Dialog>
  );
}

/** A dialog's Cancel, beside its form's submit button. */
export function DialogCancel() {
  const { t } = useUI();
  return (
    <DialogClose asChild>
      <Btn type="button">{t("account.cancel")}</Btn>
    </DialogClose>
  );
}
