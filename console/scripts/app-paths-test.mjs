// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// "From policy to program" on an app's page with a thousand devices (src/appProvenance.tsx): one entry per way,
// what differs, the paged and searchable devices, and all of it kept over a refresh. Serves the built console with
// made-up answers of the admin API, so it needs no server and no token. SHOTS=1 writes pictures to OUT.
//   npm run build && BROWSER=<msedge.exe> [WIDTH=390 HEIGHT=844] node scripts/app-paths-test.mjs
import { createServer } from "node:http";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = join(fileURLToPath(new URL(".", import.meta.url)), "../dist");
const id = (n) => `00000000-0000-0000-0000-${String(n).padStart(12, "0")}`;
const many = (n, f) => Array.from({ length: n }, (_, i) => f(i + 1));
const at = "2026-12-27T15:52:28Z";
const hex = (c) => c.repeat(64);
const APP = id(7);

const files = ["7z.exe", "7zFM.exe", "7zG.exe", "7-zip.dll", "7-zip32.dll", "7z.dll", "7z.sfx", "7zCon.sfx"];
const programs = (changed = []) => files.map((f, i) => ({ path: `C:\\Program Files\\7-Zip\\${f}`, sha256: hex(changed.includes(f) ? "f" : String(i)) }));
const feed = (version) => ({ feed_id: id(1), feed_name: "winget community", package_id: "7zip.7zip", version, approved_by: "user:admin@example.org", approved_at: "2026-12-15T12:54:24Z" });
const policy = (version, published_at = at) => ({ id: id(2), name: "Productivity Apps", version, published_by: "user:admin@example.org", published_at, deleted: false });
const app = { id: APP, name: "7-Zip" };
const way = (key, devices, x) => ({
  key: key.repeat(32), devices, only_device: null, first_installed_at: "2026-12-28T01:02:00Z", last_installed_at: "2026-12-29T09:40:00Z", most_common: false, missing: [], differs: [], traced: true,
  feed: feed("26.06"), app, policy: policy(23), package: { sha256: hex("6"), filename: "7z2606-x64.msi", size: 1992294 },
  ...x,
  trace: { app_key: "", name: "7-Zip 26.06 (x64 edition)", version: "26.06.00.0", channel: "mdm", installer: { sha256: hex("6") }, programs: programs(), ...x?.trace },
});
const ways = [
  way("a", 612, { most_common: true }),
  way("b", 268, { policy: policy(22, "2026-12-20T08:00:00Z"), differs: [{ kind: "policy_version" }] }),
  way("c", 79, { feed: feed("26.05"), package: { sha256: hex("5"), filename: "7z2605-x64.msi", size: 1990000 }, differs: [{ kind: "version" }], trace: { name: "7-Zip 26.05 (x64 edition)", version: "26.05.00.0", installer: { sha256: hex("5") } } }),
  way("d", 40, { traced: false, feed: null, policy: null, package: null, first_installed_at: null, last_installed_at: null, missing: ["feed", "policy", "installer", "programs"], trace: { installer: null, programs: null } }),
  way("e", 1, { only_device: { device_id: id(950), hostname: "PC-0950" }, last_installed_at: "2026-12-28T01:02:00Z", differs: [{ kind: "programs", programs_total: 1, programs: [{ path: "C:\\Program Files\\7-Zip\\7z.exe", change: "changed" }] }], trace: { programs: programs(["7z.exe"]) } }),
];
const devices = many(612, (n) => ({ device_id: id(1000 + n), hostname: `PC-${String(n).padStart(4, "0")}`, installed_at: new Date(Date.parse("2026-12-28T01:02:00Z") + n * 190000).toISOString(), updated_at: null }));
const paged = (all, q) => ({ items: all.slice(+(q.get("offset") ?? 0), +(q.get("offset") ?? 0) + +(q.get("limit") ?? 25)), total: all.length });
const asked = [];

function answer(path, q) {
  const [a, b, c, d, e, f] = path.split("/");
  if (a === "me") return { actor: "user:test", role: "owner", permissions: ["*"] };
  if (a === "setting-types") return { items: [] };
  if (a !== "apps" || b !== APP) return null;
  if (!c) return { app: { ...app, platform: "windows", package: "7zip.7zip", description: "A file archiver with a high compression ratio.", versions: [] }, versions: [], sources: [], policies: [{ id: id(2), name: "Productivity Apps", version: 23 }], installs: [] };
  if (c === "provenance" && d === "paths" && !e) return { ...paged(ways, q), devices: 1000 };
  if (f === "devices") return paged(devices.filter((x) => x.hostname.toLowerCase().includes((q.get("q") ?? "").toLowerCase())), q);
  return null;
}

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname.startsWith("/api/v1/")) {
    asked.push(url.pathname.slice(8) + url.search);
    const body = answer(url.pathname.slice(8), url.searchParams);
    res.writeHead(body ? 200 : 404, { "Content-Type": "application/json" });
    return res.end(JSON.stringify(body ?? { error: { code: "not_found", message: "not found" } }));
  }
  const file = join(dist, url.pathname === "/" ? "index.html" : url.pathname);
  if (!file.startsWith(dist) || !existsSync(file)) return res.writeHead(404).end();
  res.writeHead(200, { "Content-Type": MIME[extname(file)] ?? "application/octet-stream" }).end(readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
process.env.CONSOLE_URL = `http://127.0.0.1:${server.address().port}`;
process.env.ADMIN ??= "made-up";
process.env.OUT ??= process.env.TEMP ?? "/tmp";

const { openConsole } = await import("./browser.mjs");
const { cdp, sleep, close, out } = await openConsole();
const js = async (expression) => (await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result?.result?.value;
let bad = 0;
async function check(what, expression) {
  const until = Date.now() + 6000;
  let ok = false;
  while (!(ok = await js(`(() => { try { return !!(${expression}); } catch { return false; } })()`)) && Date.now() < until) await sleep(100);
  if (!ok) bad++;
  console.log(ok ? "ok  " : "FAIL", what, ok ? "" : JSON.stringify(await js("location.hash + ' ' + (document.querySelector('.chain-item')?.parentElement?.innerText ?? document.querySelector('main')?.innerText ?? '').slice(0, 600)")));
}
async function shot(name) {
  if (!process.env.SHOTS) return;
  await js(`[...document.querySelectorAll("main h2, main h3")].find((h) => h.innerText.includes("From policy"))?.scrollIntoView({ block: "start" }); true`);
  await sleep(400);
  const { result } = await cdp("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(out, `${name}.png`), Buffer.from(result.data, "base64"));
}
const ITEM = (n) => `document.querySelectorAll(".chain-item")[${n}]`;
const click = (find) => js(`(${find})?.click(); true`);
const button = (s) => `[...document.querySelectorAll("main .chain-item button, main .pager button")].find((b) => b.innerText.trim() === ${JSON.stringify(s)})`;
const listed = () => asked.filter((x) => x.includes("/devices?"));

try {
  await js(`localStorage.setItem("mydm.folds", "{}"); location.hash = "#/app/${APP}"; true`);
  await sleep(300);
  await cdp("Page.reload");
  const FOLD = `[...document.querySelectorAll(".fold-button")].find((b) => b.innerText.includes("From policy to program"))`;
  await check("folded, with how many devices and ways", `${FOLD}.closest("section").innerText.includes("1,000 devices · 5 different ways")`);
  await click(FOLD);
  await check("a thousand devices are five entries", `document.querySelectorAll(".chain-item").length === 5`);
  await check("the most common one first and open", `${ITEM(0)}.open && ${ITEM(0)}.innerText.includes("612 devices") && ${ITEM(0)}.innerText.includes("Most common") && !${ITEM(1)}.open`);
  await check("another policy version is named", `${ITEM(1)}.innerText.includes("Differs: Policy version 22")`);
  await check("another version is named", `${ITEM(2)}.innerText.includes("Differs: Version 26.05.00.0")`);
  await check("what nobody reported is said", `${ITEM(3)}.innerText.includes("doesn't report how the app got there")`);
  await check("a program with another hash is named, with its device", `${ITEM(4)}.innerText.includes("PC-0950") && ${ITEM(4)}.innerText.includes("7z.exe has another hash")`);
  if (listed().length) bad++, console.log("FAIL the devices are asked for before anybody opens the list", listed());
  await shot("entries");
  await click(button("Show 612 devices"));
  await check("its devices, a page of them", `${ITEM(0)}.querySelectorAll("tbody tr").length === 25 && ${ITEM(0)}.innerText.includes("1–25 of 612")`);
  await shot("devices");
  await click(`${ITEM(0)}.querySelector('[aria-label="Page 2"]')`);
  await check("the second page", `${ITEM(0)}.innerText.includes("PC-0026")`);
  await click(`${ITEM(1)}.querySelector("summary")`);
  await check("two entries open beside each other", `${ITEM(0)}.open && ${ITEM(1)}.open`);
  await cdp("Page.reload");
  await sleep(500);
  await check("a refresh keeps the entries, the list and its page", `${ITEM(0)}.open && ${ITEM(1)}.open && !${ITEM(2)}.open && ${ITEM(0)}.innerText.includes("PC-0026")`);
  await js(`(() => { const i = ${ITEM(0)}.querySelector("input"); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(i, "0612"); i.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`);
  await check("a search finds the last device from the second page", `${ITEM(0)}.querySelectorAll("tbody tr").length === 1 && ${ITEM(0)}.innerText.includes("PC-0612")`);
  await check("and stays out of the address", `!location.hash.includes("0612")`);
  await click(`${ITEM(0)}.querySelector("summary")`);
  await click(`${ITEM(1)}.querySelector("summary")`);
  await check("all closed stays closed", `document.querySelectorAll(".chain-item[open]").length === 0`);
  await click(`${ITEM(4)}.querySelector("summary")`);
  await check("one device: linked in its step, no list", `${ITEM(4)}.querySelector('.chain a[href*="app-origins"]').innerText === "PC-0950" && !${ITEM(4)}.innerText.includes("Show 1 device")`);
  await check("nothing is wider than the window", `document.documentElement.scrollWidth <= innerWidth`);
  await shot("one-device");
} finally {
  await close();
  server.close();
}
console.log(bad ? `${bad} failed` : "all passed");
process.exit(bad ? 1 : 0);
