import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { cn } from "@/lib/utils";
import { Icon } from "./Icon";

// Toasts: success only (errors stay inline by the control). Bottom-left (bottom-start in
// right-to-left), newest at the bottom, at most three, each for six seconds (paused while
// hovered or focused), in a polite live region. Built here rather than with sonner, which
// injects its own styles (the CSP only lets nonced <style> elements in).

export interface ToastOptions {
  /** A link to follow up ("View sessions"): its href and its text. */
  href?: string;
  linkLabel?: string;
}

interface ToastItem extends ToastOptions {
  id: number;
  message: string;
}

const ToastContext = createContext<(message: string, opts?: ToastOptions) => void>(() => {});

/** Shows a success toast: const toast = useToast(); toast(t("admin.users.saved")). */
export const useToast = () => useContext(ToastContext);

export const toastLimit = 3;
export const toastMillis = 6000;

/** Holds the toast stack for everything inside it (the console wraps every view in one). */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const next = useRef(1);
  const dismiss = useCallback((id: number) => setItems((xs) => xs.filter((x) => x.id !== id)), []);
  const show = useCallback((message: string, opts?: ToastOptions) => {
    const id = next.current++;
    setItems((xs) => [...xs, { id, message, ...opts }].slice(-toastLimit));
  }, []);
  return (
    <ToastContext.Provider value={show}>
      {children}
      <ToastStack items={items} dismiss={dismiss} />
    </ToastContext.Provider>
  );
}

function ToastStack({ items, dismiss }: { items: ToastItem[]; dismiss: (id: number) => void }) {
  const { t } = useUI();
  return (
    <section
      className="pointer-events-none fixed start-4 end-4 bottom-4 z-[60] flex flex-col gap-2 md:end-auto md:start-6 md:bottom-6 md:w-[min(32.5rem,calc(100vw-3rem))]"
      aria-live="polite"
      aria-label={t("admin.toast.region")}
    >
      {items.map((x) => (
        <Toast key={x.id} item={x} dismiss={dismiss} />
      ))}
    </section>
  );
}

function Toast({ item, dismiss }: { item: ToastItem; dismiss: (id: number) => void }) {
  const { t } = useUI();
  const [paused, setPaused] = useState(false);
  useEffect(() => {
    if (paused) return;
    const h = window.setTimeout(() => dismiss(item.id), toastMillis);
    return () => window.clearTimeout(h);
  }, [paused, item.id]);
  return (
    <div
      className={cn(
        "pointer-events-auto flex items-center gap-2.5 rounded-xl bg-inverse py-2.5 ps-3.5 pe-2 text-sm text-inverse-foreground shadow-dialog",
        "animate-in duration-200 fade-in-0 slide-in-from-bottom-2 motion-reduce:animate-none",
      )}
      role="status"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
    >
      <Icon name="check" className="text-inverse-link" />
      <span className="min-w-0 flex-1">{item.message}</span>
      {item.href && item.linkLabel && (
        <a href={item.href} className="font-semibold whitespace-nowrap text-inverse-link underline underline-offset-2">
          {item.linkLabel}
        </a>
      )}
      <button
        type="button"
        className="inline-flex size-8 shrink-0 items-center justify-center rounded-md text-inverse-foreground/80 transition-colors outline-none hover:bg-inverse-foreground/15 hover:text-inverse-foreground focus-visible:ring-2 focus-visible:ring-inverse-link"
        aria-label={t("admin.dismiss")}
        onClick={() => dismiss(item.id)}
      >
        <Icon name="close" size={14} className="size-3.5" />
      </button>
    </div>
  );
}
