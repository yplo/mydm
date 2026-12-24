// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Screenshots of every first-run wizard step for docs/FIRST-RUN.md, against a NEW server that waits
// for setup (a throwaway database), with a headless Chromium-family browser over the DevTools
// protocol (no extra packages). It fills each step with made-up answers and finishes the setup.
//
//   BROWSER="C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" CONSOLE_URL=http://127.0.0.1:8080 \
//   CODE=<setup code from the server's log> OUT=docs/images node console/scripts/wizard-screenshots.mjs
import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const browser = process.env.BROWSER;
const base = process.env.CONSOLE_URL ?? "http://127.0.0.1:8080";
const code = process.env.CODE;
const out = process.env.OUT ?? "docs/images";
const width = Number(process.env.WIDTH ?? 1280);
const height = Number(process.env.HEIGHT ?? 900);
if (!browser || !code) throw new Error("set BROWSER and CODE");
mkdirSync(out, { recursive: true });

const port = 9300 + Math.floor(Math.random() * 500);
const proc = spawn(browser, [
  "--headless=new",
  `--remote-debugging-port=${port}`,
  `--window-size=${width},${height}`,
  "--no-first-run",
  "--disable-extensions",
  "--lang=en-SG",
  `--user-data-dir=${join(process.env.TEMP ?? "/tmp", "mydm-wizard-shots-" + port)}`,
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
const ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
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
const js = async (expression) => (await cdp("Runtime.evaluate", { expression, returnByValue: true })).result?.result?.value;

/** Types into the n-th text field of the wizard's form (inputs that aren't checkboxes). */
const fill = (n, text) =>
  js(`(() => { const i = [...document.querySelectorAll(".wizard form input:not([type=checkbox], [type=radio])")][${n}]; if (!i) return false;
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set; set.call(i, ${JSON.stringify(text)});
    i.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`);
/** Picks a value in the n-th select of the form. */
const pick = (n, value) =>
  js(`(() => { const s = [...document.querySelectorAll(".wizard form select")][${n}]; if (!s) return false;
    const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set; set.call(s, ${JSON.stringify(value)});
    s.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`);
/** Waits until the expression is true (a busy PC loads the console slowly). */
const until = async (expression, what) => {
  for (let i = 0; i < 300; i++) {
    if (await js(expression)) return;
    await sleep(200);
  }
  throw new Error(`timed out: ${what}`);
};
const step = `document.querySelector(".signin h2")?.textContent ?? ""`;
/** Clicks the first button whose text contains this, and waits for the next step. */
const click = async (text) => {
  const before = await js(step);
  await js(`(() => { [...document.querySelectorAll("button")].find((b) => b.textContent.includes(${JSON.stringify(text)}))?.click(); return true; })()`);
  await until(`(${step}) !== ${JSON.stringify(before)}`, `the step after "${before}"`);
  await sleep(500);
};
const tick = (label) =>
  js(`(() => { [...document.querySelectorAll(".wizard label.check")].find((l) => l.textContent.includes(${JSON.stringify(label)}))?.querySelector("input")?.click(); return true; })()`);
const shot = async (name) => {
  // The card's height decides the picture's: shoot the card with a margin, not the whole window.
  const r = await js(`(() => { const b = document.querySelector(".signin").getBoundingClientRect(); return [b.x, b.y, b.width, b.height]; })()`);
  const [x, y, w, h] = r ?? [0, 0, width, height];
  const m = 24;
  const clip = { x: Math.max(0, x - m), y: Math.max(0, y - m), width: w + 2 * m, height: h + 2 * m, scale: 1 };
  const res = await cdp("Page.captureScreenshot", { format: "png", clip, captureBeyondViewport: true });
  writeFileSync(join(out, `${name}.png`), Buffer.from(res.result.data, "base64"));
  console.log(`${name}.png`);
};

await cdp("Page.enable");
await cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
await cdp("Emulation.setTimezoneOverride", { timezoneId: "Asia/Singapore" });
await cdp("Page.navigate", { url: base + "/" });
await sleep(1000);
await js(`localStorage.setItem("mydm.theme", ${JSON.stringify(process.env.THEME ?? "light")}); true`);
await cdp("Page.reload", { ignoreCache: true });
await sleep(1000);
await until(`!!document.querySelector(".wizard form input")`, "the setup page");
await sleep(500);

await fill(0, code);
await shot("first-run-1-code");
await click("Next");
await fill(0, "alex");
await fill(1, "Alex Tan");
await fill(2, "correct horse battery staple");
await fill(3, "correct horse battery staple");
await tick("second administrator");
await sleep(300);
await fill(4, "sam");
await fill(5, "Sam Lee");
await fill(6, "another long passphrase");
await fill(7, "another long passphrase");
await shot("first-run-2-administrator");
await click("Next");
await fill(0, "Example Pte Ltd");
await pick(0, "SG");
await fill(1, "Asia/Singapore");
await shot("first-run-3-organization");
await click("Next");
await shot("first-run-4-device-admin");
await click("Next");
await shot("first-run-5-sign-in");
await click("Next");
await shot("first-run-6-feeds");
await click("Next");
await shot("first-run-7-groups");
await click("Next");
await tick("your own WSUS server");
await sleep(300);
await fill(0, "https://wsus.example:8531");
await shot("first-run-8-windows-updates");
await click("Next");
await shot("first-run-9-review");
await click("Set up this server");
await shot("first-run-10-done");
ws.close();
proc.kill();
process.exit(0);
