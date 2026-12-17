import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useUI } from "../../App";
import { Icon } from "./Icon";

// Toasts: success only (errors stay inline by the control). Bottom-left, newest at the
// bottom, at most three, each for six seconds, in a polite live region.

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
    <div className="gh-admin-toasts" aria-live="polite" aria-label={t("admin.toast.region")}>
      {items.map((x) => (
        <Toast key={x.id} item={x} dismiss={dismiss} />
      ))}
    </div>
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
      className="gh-admin-toast"
      role="status"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
    >
      <Icon name="check" size={16} className="gh-admin-toast-icon" />
      <span className="gh-admin-grow">{item.message}</span>
      {item.href && item.linkLabel && <a href={item.href}>{item.linkLabel}</a>}
      <button type="button" className="gh-admin-iconbutton gh-admin-toast-close" aria-label={t("admin.dismiss")} onClick={() => dismiss(item.id)}>
        <Icon name="close" size={14} />
      </button>
    </div>
  );
}
