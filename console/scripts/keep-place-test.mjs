// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Does a page stay where the person was after a refresh, Back and a copied link (src/place.ts)? Serves the
// built console with made-up answers of the admin API, so it needs no server and no token.
//   npm run build && BROWSER=<msedge.exe> node scripts/keep-place-test.mjs
import { createServer } from "node:http";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const dist = join(here, "../dist");
const schemas = join(here, "../../schema/settings");
const id = (n) => `00000000-0000-0000-0000-${String(n).padStart(12, "0")}`;
const many = (n, f) => Array.from({ length: n }, (_, i) => f(i + 1));
const at = "2026-12-29T00:00:00Z";

const types = readdirSync(schemas)
  .filter((f) => f.endsWith(".schema.json"))
  .map((f) => ({ type: f.replace(".schema.json", ""), schema: JSON.parse(readFileSync(join(schemas, f), "utf8")) }));
const plain = types.filter((x) => x.type.startsWith("windows.") && !x.schema["x-editor"] && x.schema.type === "object").slice(0, 14);
const policies = many(60, (n) => ({ id: id(n), name: `Policy ${n}`, latest_version: 1, created_at: at, updated_at: at }));
const groups = many(3, (n) => ({ id: id(n), name: `Group ${n}`, created_at: at, device_count: 0 }));
const paged = (all, q) => ({ items: all.slice(+(q.get("offset") ?? 0), +(q.get("offset") ?? 0) + +(q.get("limit") ?? 25)), total: all.length });
const asked = [];

function answer(path, q) {
  const [a, b, c] = path.split("/");
  switch (a) {
    case "me":
      return { actor: "user:test", role: "owner", permissions: ["*"] };
    case "policies":
      if (!b) return policies;
      if (c === "versions") return { policy: { settings: plain.map((x) => ({ type: x.type, id: "default", platforms: ["windows"], value: {} })) } };
      return c ? null : { ...policies.find((p) => p.id === b), versions: [{ version: 1, published_at: at, published_by: "user:test" }] };
    case "setting-types":
      return b ? null : { items: types };
    case "device-groups":
      return b ? null : groups;
    case "audit":
      return { ...paged(many(80, (n) => ({ id: n, at, actor: "user:test", action: `entry.${n}`, target: null, detail: {} })), q), chain_ok: true, first_bad_id: null };
    case "games":
      return { ...paged(many(80, (n) => ({ platform: "windows", launcher: "steam", id: String(n), name: `Game ${n}`, devices: 1, paths: [], versions: [] })), q), devices: 1, reporting: 1, launchers: [] };
    case "devices":
      return b ? null : { items: [], counts: { total: 0, compliant: 0, non_compliant: 0, not_seen: 0 } };
    case "settings":
      return b ? null : { categories: [], settings: [], server: [], kek_available: true };
    default:
      return null;
  }
}

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };
const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname.startsWith("/api/v1/")) {
    // The permissions come last, as they may on a slow line: a page must wait for them, not show another part.
    if (url.pathname.endsWith("/me")) await new Promise((r) => setTimeout(r, 400));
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
const { cdp, sleep, close } = await openConsole();
const js = async (expression) => (await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result?.result?.value;
// What broke when a page doesn't load: React says it in the console, not as an answer.
await cdp("Page.addScriptToEvaluateOnNewDocument", { source: `window.broke = []; addEventListener("error", (e) => broke.push(String(e.error?.stack ?? e.message).slice(0, 600)));` });
let bad = 0;
/** Waits until the expression is true; says what it was after 6 s if it never is. */
async function check(what, expression, show = "location.hash") {
  const until = Date.now() + 6000;
  let ok = false;
  while (!(ok = await js(`(() => { try { return !!(${expression}); } catch { return false; } })()`)) && Date.now() < until) await sleep(100);
  if (!ok) bad++;
  console.log(ok ? "ok  " : "FAIL", what, ok ? "" : JSON.stringify(await js(show)));
}
const open = async (route) => {
  await js(`location.hash = ${JSON.stringify("#/" + route)}; true`);
  await sleep(150);
  await refresh();
};
async function refresh() {
  asked.length = 0;
  await js("window.old = 1; true");
  await cdp("Page.reload");
  const until = Date.now() + 8000;
  while ((await js("window.old === undefined && !!document.querySelector('main')")) !== true) {
    if (Date.now() > until) throw new Error(`the page did not load: ${await js("location.hash + ' ' + broke.join(' | ')")}`);
    await sleep(50);
  }
}
const click = (find) => js(`(${find})?.click(); true`);
const type = (label, text) =>
  js(`(() => { const i = [...document.querySelectorAll("main input")].find((x) => (x.placeholder + (x.ariaLabel ?? "")).includes(${JSON.stringify(label)})); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(i, ${JSON.stringify(text)}); i.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`);
const PAGE = (n) => `document.querySelector('main .page-links [aria-label="Page ${n}"]')`;
const isPage = (n) => `${PAGE(n)}.ariaCurrent === "page"`;
const text = (s) => `document.querySelector("main").innerText.includes(${JSON.stringify(s)})`;
const button = (s) => `[...document.querySelectorAll("main button")].find((b) => b.innerText.trim() === ${JSON.stringify(s)})`;

try {
  await open("policies");
  await check("a list opens at its first page", isPage(1));
  await click(PAGE(3));
  await check("its third page is in the address", `location.hash === "#/policies?policies.page=3"`);
  await refresh();
  await check("a refresh keeps the page", `${isPage(3)} && ${text("Policy 60")}`);
  await js(`location.hash = "#/groups"; true`);
  await check("another page has nothing of it", `location.hash === "#/groups" && ${text("Pick a group")}`, "location.hash + ' ' + document.querySelector('main').innerText.slice(0, 400)");
  await js("history.back(); true");
  await check("Back opens the list at that page", isPage(3));
  const MENU = `document.querySelector('#main-nav a[href="#/policies"]')`;
  await check("the menu is there", MENU);
  await click(MENU);
  await check("the menu opens the list from its start", `${isPage(1)} && location.hash === "#/policies"`);
  await open("policies?policies.page=99");
  await check("a page the list no longer has: its last one", isPage(3));

  await open("audit");
  await check("a list the server pages", isPage(1));
  await click(PAGE(2));
  await check("its second page", isPage(2));
  await refresh();
  await check("a refresh keeps it", isPage(2));
  const pages = asked.filter((x) => x.startsWith("audit?verify"));
  await check("and asks for no other page first", String(pages.length > 0 && pages.every((x) => x.includes("offset=25"))), JSON.stringify(pages));

  await open("devices");
  await check("the device list", text("All devices"));
  await type("serial", "Jo Example");
  await sleep(500);
  await refresh();
  await check("a refresh keeps a search", `[...document.querySelectorAll("main input")].some((i) => i.value === "Jo Example")`);
  await check("which is not in the address", `!decodeURIComponent(location.href).includes("Example")`);
  await check("and is sent with the first request", String(asked.filter((x) => x.startsWith("devices?")).every((x) => x.includes("Jo%20Example"))), JSON.stringify(asked));

  await open("apps/games");
  await check("games", isPage(1));
  await type("ame", "Game");
  await sleep(700);
  await click(PAGE(2));
  await sleep(200);
  await refresh();
  await sleep(700);
  await check("a list with a search keeps both", `${isPage(2)} && [...document.querySelectorAll("main input")].some((i) => i.value === "Game")`);

  await open(`groups/${id(1)}`);
  await check("a device group", button("Effective policy"));
  await click(button("Effective policy"));
  await sleep(200);
  await refresh();
  await check("a refresh keeps the tab", `${button("Effective policy")}.ariaSelected === "true"`);
  await js(`location.hash = "#/groups/${id(2)}"; true`);
  await check("another group opens at its first tab", `${button("Assignments")}.ariaSelected === "true"`);
  await open(`groups/${id(99)}?group.view=effective`);
  await check("a deleted group shows the list of groups", text("Pick a group"), "document.querySelector('main').innerText.slice(0, 400)");

  await open(`policy/${id(1)}`);
  await check("a policy", `document.querySelectorAll(".policy-nav .in-cat").length > 9`, "document.querySelector('main')?.innerText.slice(0, 600)");
  const nth = `[...document.querySelectorAll(".policy-nav .in-cat")][9]`;
  const TOP = `(() => { const line = 8; return [...document.querySelectorAll("main .anchor[id]")].filter((e) => e.getBoundingClientRect().top - (parseFloat(getComputedStyle(e).scrollMarginTop) || 0) <= line).at(-1)?.id; })()`;
  await click(nth);
  await check("the side menu's entry is in the address", `location.hash.includes("policy.at=policy-windows-")`);
  await sleep(1200);
  const part = await js(TOP);
  await refresh();
  await check(`a refresh goes back to it (${part})`, `${TOP} === ${JSON.stringify(part)}`, TOP);
  await sleep(4500);
  await check("and stays there", `${TOP} === ${JSON.stringify(part)} && location.hash.includes(${JSON.stringify(part)})`, `${TOP} + " " + location.hash`);
  await js(`window.scrollTo(0, 0); document.querySelector("main").scrollTo(0, 0); true`);
  await check("at the top the address is plain again", `location.hash === "#/policy/${id(1)}"`);
  await open(`policy/${id(1)}?policy.at=policy-setting-400`);
  await check("a part that is gone: the policy's top", `document.querySelectorAll(".policy-nav .in-cat").length > 9 && window.scrollY === 0`);

  await js(`location.hash = "#/settings/api-tokens"; true`);
  const SECTION = `document.querySelector('main a[href="#/settings/api-tokens"]')?.ariaCurrent`;
  await cdp("Page.addScriptToEvaluateOnNewDocument", { source: `window.seen = new Set(); setInterval(() => { const a = document.querySelector('main .settings-tree a[aria-current]'); if (a) seen.add(a.getAttribute("href")); }, 5);` });
  await refresh();
  await check("a section of Settings stays open", SECTION, "document.querySelector('main').innerHTML.slice(0, 1500)");
  await check("and no other one shows first", `[...seen].join() === "#/settings/api-tokens"`, "[...seen].join()");
} catch (e) {
  bad++;
  console.log("FAIL", String(e));
} finally {
  await close();
  server.close();
}
console.log(bad ? `${bad} failed` : "all passed");
process.exit(bad ? 1 : 0);
