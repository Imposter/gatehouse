import { useEffect, useRef, useState } from "react";
import { ApiError } from "./api";

/**
 * Captchas: Cloudflare Turnstile or Google reCAPTCHA, rendered through each provider's
 * JavaScript API (never inline code: the page's CSP allows the provider's script, frame and
 * connection origins and nothing else). The provider's script is loaded only on a page
 * that needs a captcha, and only once one is needed. Gatehouse verifies every token.
 */

export type CaptchaFlow = "signup" | "password_login" | "password_forgot" | "device_code" | "email_code";

/** What the server says about captchas (no secret: only the public site key). */
export interface CaptchaSettings {
  provider: "turnstile" | "recaptcha_v2" | "recaptcha_v3";
  site_key: string;
  script_host?: string;
  invisible?: boolean;
  /** Flows that need a captcha now. In after_failures mode others may start needing one. */
  required: string[];
  guarded: string[];
  /** Binds a Turnstile token to this sign-in. */
  cdata?: string;
}

interface TurnstileOptions {
  sitekey: string;
  action: string;
  cData?: string;
  theme: "auto" | "light" | "dark";
  callback: (token: string) => void;
  "expired-callback": () => void;
  "error-callback": () => void;
}
interface Turnstile {
  render(el: HTMLElement, o: TurnstileOptions): string;
  reset(id: string): void;
  remove(id: string): void;
}
interface RecaptchaOptions {
  sitekey: string;
  theme?: "light" | "dark";
  size?: "normal" | "invisible";
  callback: (token: string) => void;
  "expired-callback"?: () => void;
}
interface Grecaptcha {
  ready(cb: () => void): void;
  render(el: HTMLElement, o: RecaptchaOptions): number;
  reset(id?: number): void;
  execute(id: number): void;
  execute(siteKey: string, o: { action: string }): Promise<string>;
}
declare global {
  interface Window {
    turnstile?: Turnstile;
    grecaptcha?: Grecaptcha;
  }
}

const scripts = new Map<string, Promise<void>>();

/** Adds the provider's script to the page once. */
function loadScript(src: string): Promise<void> {
  let p = scripts.get(src);
  if (!p) {
    p = new Promise<void>((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.addEventListener("load", () => resolve());
      s.addEventListener("error", () => {
        scripts.delete(src);
        reject(new Error("captcha script"));
      });
      document.head.appendChild(s);
    });
    scripts.set(src, p);
  }
  return p;
}

function scriptURL(c: CaptchaSettings): string {
  if (c.provider === "turnstile") return "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
  const host = c.script_host ?? "www.google.com";
  const render = c.provider === "recaptcha_v3" ? encodeURIComponent(c.site_key) : "explicit";
  // The widget in the page's language (Google's codes: zh-CN rather than zh-Hans).
  const lang = document.documentElement.lang;
  const hl = lang ? `&hl=${encodeURIComponent(lang === "zh-Hans" ? "zh-CN" : lang)}` : "";
  return `https://${host}/recaptcha/api.js?render=${render}${hl}`;
}

const dark = () => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;

const recaptchaReady = () => new Promise<Grecaptcha>((resolve) => window.grecaptcha!.ready(() => resolve(window.grecaptcha!)));

/** The captcha for one form. */
export interface CaptchaHandle {
  /** The widget's place in the form (empty when no captcha is needed). */
  element: React.ReactNode;
  /** A fresh token for the request, or "" when this request needs none. */
  token: () => Promise<string>;
  /** After each request: tokens work once. A captcha_required answer turns the widget on. */
  after: (e?: unknown) => void;
}

/**
 * useCaptcha guards one form's flow. With settings undefined, or a flow that doesn't need a
 * captcha yet, it renders nothing and token() resolves to "".
 */
export function useCaptcha(settings: CaptchaSettings | undefined, flow: CaptchaFlow): CaptchaHandle {
  const [forced, setForced] = useState(false);
  const needed = !!settings && (settings.required.includes(flow) || (forced && settings.guarded.includes(flow)));
  const box = useRef<HTMLDivElement>(null);
  const widget = useRef<{ id: string | number; token: string; waiting?: (t: string) => void }>(undefined);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!needed || !settings || settings.provider === "recaptcha_v3") return;
    let live = true;
    const el = box.current!;
    loadScript(scriptURL(settings)).then(
      async () => {
        if (!live) return;
        const w: { id: string | number; token: string; waiting?: (t: string) => void } = { id: "", token: "" };
        const got = (t: string) => {
          w.token = t;
          w.waiting?.(t);
          w.waiting = undefined;
        };
        if (settings.provider === "turnstile") {
          w.id = window.turnstile!.render(el, {
            sitekey: settings.site_key,
            action: flow,
            cData: settings.cdata,
            theme: "auto",
            callback: got,
            "expired-callback": () => (w.token = ""),
            "error-callback": () => (w.token = ""),
          });
        } else {
          const g = await recaptchaReady();
          if (!live) return;
          w.id = g.render(el, {
            sitekey: settings.site_key,
            theme: dark() ? "dark" : "light",
            size: settings.invisible ? "invisible" : "normal",
            callback: got,
            "expired-callback": () => (w.token = ""),
          });
        }
        widget.current = w;
      },
      () => live && setFailed(true),
    );
    return () => {
      live = false;
      const w = widget.current;
      widget.current = undefined;
      if (w && settings.provider === "turnstile") window.turnstile?.remove(String(w.id));
      el.replaceChildren();
    };
  }, [needed, settings?.provider, settings?.site_key, settings?.cdata]);

  async function token(): Promise<string> {
    if (!needed || !settings) return "";
    if (failed) throw new ApiError(503, "captcha_unavailable");
    if (settings.provider === "recaptcha_v3") {
      await loadScript(scriptURL(settings));
      const g = await recaptchaReady();
      return g.execute(settings.site_key, { action: flow });
    }
    const w = widget.current;
    if (!w) throw new ApiError(403, "captcha_required");
    if (w.token) return w.token;
    if (settings.provider === "recaptcha_v2" && settings.invisible) {
      return new Promise<string>((resolve) => {
        w.waiting = resolve;
        window.grecaptcha!.execute(w.id as number);
      });
    }
    throw new ApiError(403, "captcha_required");
  }

  function after(e?: unknown) {
    if (e instanceof ApiError && (e.code === "captcha_required" || e.code === "captcha_failed")) setForced(true);
    const w = widget.current;
    if (!w) return;
    w.token = "";
    if (settings?.provider === "turnstile") window.turnstile?.reset(String(w.id));
    else window.grecaptcha?.reset(w.id as number);
  }

  const visible = needed && settings!.provider !== "recaptcha_v3";
  const element = visible ? <div ref={box} className={settings!.invisible ? "gh-captcha gh-captcha-invisible flex justify-center" : "gh-captcha flex min-h-[65px] justify-center"} /> : null;
  return { element, token, after };
}

/** Runs a request with the form's captcha token, then resets the captcha. */
export async function withCaptcha<T>(c: CaptchaHandle, run: (token: string) => Promise<T>): Promise<T> {
  let t: string;
  try {
    t = await c.token();
  } catch (e) {
    c.after(e);
    throw e;
  }
  try {
    const out = await run(t);
    c.after();
    return out;
  } catch (e) {
    c.after(e);
    throw e;
  }
}
