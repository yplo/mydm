// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Step-by-step pictures of the console for the animated GIFs in the guides: one folder per tour with
// the pictures and steps.json, which scripts/make-gif.py turns into a GIF. The tours only look: they
// open forms but never submit one, so they can run against a server people use.
//
//   BROWSER=<msedge.exe> CONSOLE_URL=http://127.0.0.1:8080 ADMIN=<token> OUT=agent/dist/tours \
//   node console/scripts/tour.mjs apps settings
//   python scripts/make-gif.py agent/dist/tours/console-apps docs/images/console-apps-flow.gif
//
// A step first goes to `go`, types `type` ([input label or placeholder, text]) and
// scrolls to `scroll` (heading), then takes its picture; `click` (button, link or tab text) is ringed in the
// picture and clicked afterwards; `row` looks for it in the table row with that text.
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openConsole } from "./browser.mjs";

const TOURS = {
  apps: [
    { go: "settings/app-feeds", caption: "Settings, App feeds: where apps come from", click: "Add apps from feeds" },
    { type: ["Search, or leave empty", "vlc"], caption: "Apps, Feeds: search every feed for an app", click: "Search", exact: true },
    { wait: 20000, caption: "Track app keeps it in the catalog; Add to policy also puts it in a policy", click: "Catalog" },
    { type: ["Filter by name or package", "vlc"], caption: "Catalog: one row per app, with the policies that use it", click: "Show the packages of VLC media player" },
    { wait: 500, caption: "Each platform's package has its own versions and approval", click: "VideoLAN.VLC", exact: true },
    { wait: 1500, caption: "The app's page: versions, approval and rollout per group", click: "Add to policy" },
    { wait: 1000, caption: "Pick the policy and how the app reaches devices" },
    { go: "policies", caption: "The policy lists its apps", click: "Apps: Audio and video (open source) (Windows devices)" },
    { wait: 1500, scroll: "Apps and settings", caption: "The policy's apps and settings, and the device groups that get them at their next sync" },
  ],
  settings: [
    { go: "settings", caption: "Settings: a tree of every section", click: "Find a setting" },
    { type: ["Find a setting", "phone"], caption: "Find a setting narrows the tree", click: "Helpdesk" },
    { wait: 800, caption: "Change the values and press Save" },
  ],
};

const wanted = process.argv.slice(2);
if (!wanted.length || wanted.some((n) => !TOURS[n])) throw new Error(`name one or more of: ${Object.keys(TOURS).join(", ")}`);
const { cdp, sleep, base, out, close } = await openConsole();
// The banners that ask an Owner to finish something are put off, as "Later" does.
await cdp("Page.addScriptToEvaluateOnNewDocument", {
  source: `try { for (const k of ["mydm-upgrade-later", "mydm-cert-health-later"]) sessionStorage.setItem(k, "1"); } catch { /* no page yet */ }`,
});
const run = async (f, ...args) => {
  const r = await cdp("Runtime.evaluate", { expression: `(${f})(...${JSON.stringify(args)})`, returnByValue: true });
  return r.result?.result?.value;
};

// The helpers below run in the page.
const type = (label, text) => {
  const i = [...document.querySelectorAll("input")].find((x) => ((x.getAttribute("aria-label") ?? "") + " " + x.placeholder).includes(label));
  if (!i) return false;
  i.focus();
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(i, text);
  i.dispatchEvent(new Event("input", { bubbles: true }));
  return true;
};
const scroll = (text) => {
  const h = [...document.querySelectorAll("h1,h2,h3,legend")].find((x) => x.textContent.includes(text));
  h?.scrollIntoView({ block: "start" });
  return !!h;
};
const target = (text, row, exact) => {
  const scope = row ? [...document.querySelectorAll("tr")].filter((r) => r.textContent.includes(row) && r.textContent.includes(text)) : [document.querySelector("main") ?? document.body, document.querySelector("aside, nav")].filter(Boolean);
  const els = scope.flatMap((s) => [...s.querySelectorAll("button, a, input")]).filter((x) => x.offsetParent !== null || x.getClientRects().length > 0);
  const name = (e) => (e.tagName === "INPUT" ? (e.getAttribute("aria-label") ?? "") + e.placeholder : e.textContent.trim() || (e.getAttribute("aria-label") ?? "")).trim();
  const rows = [...document.querySelectorAll("tr")];
  const e = els.find((x) => name(x) === text) ?? (exact ? undefined : els.find((x) => name(x).includes(text)) ?? rows.find((x) => name(x).includes(text)));
  if (!e) return null;
  const inView = e.getBoundingClientRect();
  if (inView.top < 0 || inView.bottom > innerHeight) e.scrollIntoView({ block: "center" });
  const r = e.getBoundingClientRect();
  return [r.x, r.y, r.width, r.height].map(Math.round);
};

let failed = false;
for (const name of wanted) {
  const folder = join(out, `console-${name}`);
  rmSync(folder, { recursive: true, force: true });
  mkdirSync(folder, { recursive: true });
  const frames = [];
  for (const s of TOURS[name]) {
    const missing = (what) => {
      console.error(`${name} step ${frames.length + 1}: ${what} not found`);
      failed = true;
    };
    if (s.go) {
      await cdp("Page.navigate", { url: `${base}/#/${s.go}` });
      await sleep(500);
      await cdp("Page.reload", { ignoreCache: true });
      await sleep(3000);
    }
    if (s.wait) await sleep(s.wait);
    for (let i = 0; i < 60 && (await run(() => document.body.innerText.includes("Loading…") || document.body.innerText.includes("Loading..."))); i++) await sleep(500);
    if (s.type && !(await run(type, ...s.type))) missing(`input "${s.type[0]}"`);
    if (s.type) await sleep(1200);
    if (s.scroll && !(await run(scroll, s.scroll))) missing(`heading "${s.scroll}"`);
    const ring = s.click ? await run(target, s.click, s.row ?? "", !!s.exact) : null;
    if (s.click && !ring) missing(`"${s.click}"`);
    await sleep(500);
    const shot = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    const file = `${String(frames.length + 1).padStart(2, "0")}.png`;
    writeFileSync(join(folder, file), Buffer.from(shot.result.data, "base64"));
    frames.push({ file, caption: s.caption, ring });
    if (ring) {
      const at = { x: ring[0] + Math.min(ring[2] / 2, 200), y: ring[1] + ring[3] / 2, button: "left", clickCount: 1 };
      await cdp("Input.dispatchMouseEvent", { type: "mousePressed", ...at });
      await cdp("Input.dispatchMouseEvent", { type: "mouseReleased", ...at });
      await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: 0, y: 0 });
    }
    await sleep(800);
  }
  writeFileSync(join(folder, "steps.json"), JSON.stringify({ frames }, null, 1));
  console.log(`${folder}: ${frames.length} steps`);
}
await close();
process.exit(failed ? 1 : 0);
