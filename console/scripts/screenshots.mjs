// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Capture console screenshots for docs/ with a headless Chromium-family browser over the DevTools
// protocol (no extra packages). Signs in by putting the admin token in sessionStorage, the same place
// the sign-in form puts it; the token never appears in a screenshot.
//
//   THEME=dark BROWSER="C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" \
//   CONSOLE_URL=http://127.0.0.1:8080 ADMIN=<token> OUT=docs/images node console/scripts/screenshots.mjs page=route ...
//
// Each argument is name=route, e.g. web-devices=devices web-device=device/<id>. CLICK=name:Button
// clicks buttons first; TYPE=name:<input aria-label>|text then types into an input.
import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const browser = process.env.BROWSER;
const base = process.env.CONSOLE_URL ?? "http://127.0.0.1:8080";
const token = process.env.ADMIN;
const out = process.env.OUT ?? "docs/images";
const width = Number(process.env.WIDTH ?? 1280);
const height = Number(process.env.HEIGHT ?? 860);
if (!browser || !token) throw new Error("set BROWSER and ADMIN");
mkdirSync(out, { recursive: true });

const port = 9300 + Math.floor(Math.random() * 500);
const proc = spawn(browser, [
  "--headless=new",
  `--remote-debugging-port=${port}`,
  `--window-size=${width},${height}`,
  "--no-first-run",
  "--disable-extensions",
  `--user-data-dir=${join(process.env.TEMP ?? "/tmp", "mydm-shots-" + port)}`,
  "about:blank",
]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let targets;
for (let i = 0; i < 50 && !targets; i++) {
  await sleep(200);
  try {
    targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
  } catch {
    /* not up yet */
  }
}
const page = targets.find((t) => t.type === "page");
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let id = 0;
const pending = new Map();
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  }
};
const cdp = (method, params = {}) =>
  new Promise((resolve) => {
    const n = ++id;
    pending.set(n, resolve);
    ws.send(JSON.stringify({ id: n, method, params }));
  });

await cdp("Page.enable");
await cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
await cdp("Page.navigate", { url: base + "/" });
await sleep(1500);
await cdp("Runtime.evaluate", { expression: `sessionStorage.setItem("mydm.token", ${JSON.stringify(token)}); true` });
// THEME=light|dark pins the console theme for the shots (default light, so the docs stay consistent).
await cdp("Runtime.evaluate", { expression: `localStorage.setItem("mydm.theme", ${JSON.stringify(process.env.THEME ?? "light")}); true` });

for (const arg of process.argv.slice(2)) {
  const [name, route] = arg.split("=");
  await cdp("Page.navigate", { url: `${base}/#/${route}` });
  // Let the fragment navigation commit first, or the reload can land on the old address.
  await sleep(500);
  await cdp("Page.reload", { ignoreCache: true });
  await sleep(2500);
  if (process.env.CLICK) {
    // Optional: click the first button with this text before the shot (e.g. "Generate QR"); several
    // clicks in turn separated by "|" (e.g. "web-admx-templates:Windows Components|Camera").
    const [rname, texts] = process.env.CLICK.split(":");
    if (rname === name) {
      for (const text of texts.split("|")) {
        await cdp("Runtime.evaluate", {
          expression: `[...document.querySelectorAll("button")].find(b => b.textContent.includes(${JSON.stringify(text)}))?.click(); true`,
        });
        await sleep(1500);
      }
    }
  }
  if (process.env.SELECT) {
    // Optional: pick an option in the first <select> that has it, by its value, after any clicks
    // (e.g. "appstore-feed-rpm-preset:epel-9" picks the EPEL 9 preset), and scroll it to the top.
    const [rname, value] = process.env.SELECT.split(/:(.*)/s);
    if (rname === name) {
      await cdp("Runtime.evaluate", {
        expression: `(() => { const s = [...document.querySelectorAll("select")].find(x => [...x.options].some(o => o.value === ${JSON.stringify(value)})); if (!s) return false; const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set; set.call(s, ${JSON.stringify(value)}); s.dispatchEvent(new Event("change", { bubbles: true })); s.scrollIntoView({ block: "start" }); return true; })()`,
      });
      await sleep(1500);
    }
  }
  if (process.env.TYPE) {
    // Optional: type into the input whose aria-label contains the given text, after any clicks
    // (e.g. "web-package-suggest:App name or package ID|zip"), so a suggestion popup shows.
    const [rname, rest] = process.env.TYPE.split(/:(.*)/s);
    if (rname === name) {
      const [label, text] = rest.split("|");
      await cdp("Runtime.evaluate", {
        expression: `(() => { const i = [...document.querySelectorAll("input")].find(x => (x.getAttribute("aria-label") ?? "").includes(${JSON.stringify(label)})); if (!i) return false; i.focus(); const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set; set.call(i, ${JSON.stringify(text)}); i.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`,
      });
      await sleep(2000);
      if (process.env.SUBMIT === name) {
        // Optional: submit the typed text (the input's form, as Enter does) and close any popup.
        await cdp("Runtime.evaluate", {
          expression: `(() => { document.activeElement?.form?.requestSubmit(); return true; })()`,
        });
        await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
        await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
        await cdp("Runtime.evaluate", { expression: `document.activeElement?.blur(); true` });
        await sleep(2500);
      }
    }
  }
  if (process.env.SCROLL) {
    // Optional: scroll the first heading containing this text to the top (e.g. a section far down
    // the Settings page: "web-sizing:Memory, disk and network").
    const [rname, text] = process.env.SCROLL.split(/:(.*)/s);
    if (rname === name) {
      await cdp("Runtime.evaluate", {
        expression: `[...document.querySelectorAll("h1,h2,h3,legend")].find(h => h.textContent.includes(${JSON.stringify(text)}))?.scrollIntoView({ block: "start" }); true`,
      });
      await sleep(800);
    }
  }
  const shot = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  writeFileSync(join(out, `${name}.png`), Buffer.from(shot.result.data, "base64"));
  console.log("saved", name);
}
ws.close();
proc.kill();
