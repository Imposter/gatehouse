// Renders Gatehouse UI screenshots from a local demo server with headless Chrome (CDP).
// Usage: node shoot.mjs <issuer> <outdir>   (run.sh starts the server and calls this)
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [issuer, out] = process.argv.slice(2);
const chrome = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const profile = mkdtempSync(join(tmpdir(), "gh-shots-"));
const proc = spawn(chrome, ["--headless=new", "--remote-debugging-port=9333", `--user-data-dir=${profile}`,
  "--no-first-run", "--hide-scrollbars", "--disable-extensions", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let targets;
for (let i = 0; i < 50 && !targets; i++) {
  try { targets = await (await fetch("http://127.0.0.1:9333/json/list")).json(); } catch { await sleep(200); }
}
const page = targets.find((t) => t.type === "page");
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let seq = 0;
const pending = new Map();
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
};
const send = (method, params = {}) => new Promise((res, rej) => {
  const id = ++seq;
  pending.set(id, (msg) => (msg.error ? rej(new Error(method + ": " + msg.error.message)) : res(msg.result)));
  ws.send(JSON.stringify({ id, method, params }));
});
const evaluate = async (expr) => (await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true })).result.value;
const waitFor = async (expr, what) => {
  for (let i = 0; i < 100; i++) { if (await evaluate(expr)) return; await sleep(100); }
  throw new Error("timed out waiting for " + what);
};
const go = async (url) => { await send("Page.navigate", { url }); await sleep(600); };
const fill = (selector, value) => evaluate(`(() => {
  const el = document.querySelector(${JSON.stringify(selector)});
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  set.call(el, ${JSON.stringify(value)});
  el.dispatchEvent(new Event("input", { bubbles: true }));
  return true;
})()`);
const scheme = (value) => send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value }] });
const shot = async (name) => {
  for (const s of ["light", "dark"]) {
    await scheme(s);
    await sleep(300);
    // Crop to the card with a margin, so the image stays readable when the README scales it down.
    const r = await evaluate(`(() => { const b = document.querySelector(".gh-card").getBoundingClientRect();
      return { x: b.x, y: b.y, width: b.width, height: b.height }; })()`);
    const pad = 32;
    const clip = { x: r.x - pad, y: Math.max(0, r.y - pad), width: r.width + 2 * pad, height: r.height + 2 * pad, scale: 1 };
    const { data } = await send("Page.captureScreenshot", { format: "png", clip, captureBeyondViewport: true });
    writeFileSync(join(out, `screenshot-${name}-${s}.png`), Buffer.from(data, "base64"));
  }
  await scheme("light");
};

try {
  await send("Page.enable");
  await send("Runtime.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1100, height: 720, deviceScaleFactor: 2, mobile: false });

  // The login page, signed out.
  await go(issuer + "/account");
  await waitFor(`!!document.querySelector("input[type=email]")`, "login page");
  await shot("login");

  // Sign up a made-up account, which signs in and lands on the account page.
  await go(issuer + "/account?signup=1");
  await waitFor(`!!document.querySelector("input[autocomplete=new-password]")`, "signup page");
  await fill("input[autocomplete=name]", "Alex Rivera");
  await fill("input[autocomplete=email]", "alex@example.com");
  await fill("input[autocomplete=new-password]", "correct horse battery staple");
  await evaluate(`document.querySelector("form button[type=submit]").click(), true`);
  await waitFor(`location.pathname.endsWith("/ui/account") && document.querySelectorAll("section, .gh-card").length > 0`, "account page");
  await sleep(500);
  await shot("account");

  // The consent page for a third-party app asking for an API resource.
  const q = new URLSearchParams({
    response_type: "code", client_id: "notes-desktop", redirect_uri: "http://127.0.0.1/callback",
    scope: "openid profile email notes:read notes:write", resource: "https://api.example.com/notes",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256", state: "demo",
  });
  await go(issuer + "/authorize?" + q);
  await waitFor(`location.pathname.endsWith("/ui/consent") && !!document.querySelector("h1")`, "consent page");
  await sleep(300);
  await shot("consent");
} finally {
  ws.close();
  proc.kill();
}
