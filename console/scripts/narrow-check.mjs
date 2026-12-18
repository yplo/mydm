// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Opens console pages in a narrow window and lists those that scroll sideways, with the elements that
// stick out, so a page that doesn't fit a phone is found without looking at each one. Exits 1 when any does.
//
//   WIDTH=390 HEIGHT=844 BROWSER=<msedge.exe> CONSOLE_URL=http://127.0.0.1:8080 ADMIN=<token> \
//   node console/scripts/narrow-check.mjs [route ...]
//
// Without routes: every page of the navigation, every Apps tab, every Settings section, and the first
// device, group, policy, app, user and script. SHOTS=<folder> also saves each page as a whole-page picture.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

process.env.WIDTH ??= "390";
process.env.HEIGHT ??= "844";
const { openConsole } = await import("./browser.mjs");
const { cdp, sleep, base, close } = await openConsole();
const shots = process.env.SHOTS;
if (shots) mkdirSync(shots, { recursive: true });

const evaluate = async (expression) => {
  const r = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.error || r.result.exceptionDetails) {
    await close();
    throw new Error(JSON.stringify(r.error ?? r.result.exceptionDetails));
  }
  return r.result.result.value;
};
const open = async (route) => {
  await cdp("Page.navigate", { url: `${base}/#/${route}` });
  await sleep(1800);
};

let routes = process.argv.slice(2);
if (routes.length === 0) {
  await cdp("Page.reload");
  await sleep(1500);
  await open("settings");
  const links = await evaluate(`[...document.querySelectorAll("nav.main-nav a, .settings-tree a")].map((a) => a.getAttribute("href").slice(2)).filter(Boolean)`);
  const first = await evaluate(`(async () => {
    const get = async (p) => { const r = await fetch("/api/v1" + p, { headers: { Authorization: "Bearer " + sessionStorage.getItem("mydm.token") } }); const b = r.ok ? await r.json() : []; return Array.isArray(b) ? b : (b.items ?? []); };
    const out = [];
    for (const [p, r] of [["/devices", "device"], ["/policies", "policy"], ["/apps", "app"], ["/end-users", "end-user"], ["/scripts", "script"]]) { const l = await get(p); if (l[0]?.id) out.push(r + "/" + l[0].id); }
    return out;
  })()`);
  routes = [...new Set([...links, ...["add", "updates", "installed", "web", "control", "agent"].map((x) => "apps/" + x), ...first])];
} else {
  await cdp("Page.reload");
  await sleep(1500);
}

let bad = 0;
for (const route of routes) {
  await open(route);
  const r = await evaluate(`(() => {
    const w = document.documentElement.clientWidth;
    const scrolls = (e) => { for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) if (["auto", "scroll", "hidden"].includes(getComputedStyle(p).overflowX)) return true; return false; };
    const out = [...document.querySelectorAll("main *")].filter((e) => { const b = e.getBoundingClientRect(); return b.width > 0 && b.right > w + 1 && !scrolls(e); });
    const leaves = out.filter((e) => !out.some((o) => o !== e && e.contains(o)));
    return { wide: document.documentElement.scrollWidth - innerWidth, height: document.documentElement.scrollHeight, out: leaves.slice(0, 5).map((e) => e.tagName.toLowerCase() + (e.className && typeof e.className === "string" ? "." + e.className.trim().split(" ").join(".") : "") + " " + JSON.stringify((e.textContent ?? "").trim().slice(0, 40)) + " +" + Math.round(e.getBoundingClientRect().right - w)) };
  })()`);
  const wide = r.wide > 1 || r.out.length > 0;
  if (wide) bad++;
  console.log(wide ? "WIDE" : "ok  ", route, wide ? `+${r.wide}px` : "", `${r.height}px high`, r.out.join(" | "));
  if (shots) {
    const shot = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: Number(process.env.WIDTH), height: Math.min(r.height, 4000), scale: 0.5 } });
    writeFileSync(join(shots, `${route.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 60)}.png`), Buffer.from(shot.result.data, "base64"));
  }
}
await close();
console.log(bad ? `${bad} of ${routes.length} pages too wide` : `${routes.length} pages fit`);
process.exit(bad ? 1 : 0);
