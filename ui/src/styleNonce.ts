import { setNonce } from "get-nonce";

// The server sends each page a fresh nonce for <style> elements, in its CSP and in
// <meta name="gh-style-nonce">. The components that add one at runtime (Radix's scroll lock
// for dialogs, sheets and menus) read it from get-nonce. Imported first, before they render.
const nonce = document.querySelector<HTMLMetaElement>('meta[name="gh-style-nonce"]')?.content;
if (nonce) setNonce(nonce);
