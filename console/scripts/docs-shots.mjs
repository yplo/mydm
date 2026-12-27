// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Takes the console pictures of the guides from docs-shots.json, one entry per picture, against a lab
// server filled with sample data (docs/LAB-SETUP.md "Pictures for the guides"):
//
//   BROWSER=<msedge.exe> CONSOLE_URL=http://127.0.0.1:24940 ADMIN=<token> OUT=<folder> \
//   node console/scripts/docs-shots.mjs [name or start of a name …]
//
// A picture is refused, and the run ends with an error, when the page still loads, shows an error, a
// step finds nothing, or a visible app icon is missing or one of MyDM's stand-ins. Look at every
// picture yourself before it goes to docs/images.
//
// An entry: `name` (file name without console-…png's ending), `route` (address after `#/`; `{device:HOST}`,
// `{policy:NAME}`, `{group:NAME}`, `{ugroup:NAME}`, `{app:NAME}` and `{user:NAME}` become that item's ID), `size` ([width,
// height], default 1280 by 860), `see` (text the page must show), `standIns` (why stand-in icons are right
// here), `newServer` (only taken when named: it needs the server of labs/docs-new.env), `as` (a role such as "helpdesk" to see the page as, "demo" for demo mode's account, or "nobody" for the sign-in page), `steps`, each one of:
//   {"click": "text", "in": "text of the row or section", "exact": true}   button, link, tab, summary or label
//   {"type": ["label or placeholder", "text"]}   {"select": ["label", "value or text"]}   {"key": "Enter"}   {"focus": "label"}
//   {"check": ["text of the row", …]}   {"scroll": "heading or text"}   {"top": true}   {"wait": milliseconds or "text to appear"}   {"clip": "heading of a section"}
//   {"file": ["heading of the section", "file name"]}   a sample file from the folder FILES, for its file field
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { openConsole } from "./browser.mjs";

const list = JSON.parse(readFileSync(new URL("./docs-shots.json", import.meta.url), "utf8")).shots;
const wanted = process.argv.slice(2);
const shots = wanted.length ? list.filter((s) => wanted.some((w) => s.name === w || s.name.startsWith(w))) : list.filter((s) => !s.newServer);
for (const w of wanted) if (!list.some((s) => s.name.startsWith(w))) throw new Error(`no picture named ${w} in docs-shots.json`);

const { cdp, sleep, base, out, close } = await openConsole();
const run = async (f, ...args) => {
  const r = await cdp("Runtime.evaluate", { expression: `(${f})(...${JSON.stringify(args)})`, returnByValue: true, awaitPromise: true });
  return r.result?.result?.value;
};

// The two banners that ask an Owner to finish something are put off, as "Later" does. Then this
// remembers which server answer each blob address came from, so an icon in the page can be judged.
await cdp("Page.addScriptToEvaluateOnNewDocument", {
  source: `(() => {
    try { for (const k of ["mydm-upgrade-later", "mydm-cert-health-later"]) sessionStorage.setItem(k, "1"); } catch { /* no page yet */ }
    // Some places write dates in the browser's format and others in the console's: one format in every picture.
    for (const f of ["toLocaleString", "toLocaleDateString", "toLocaleTimeString"]) {
      const real = Date.prototype[f];
      Date.prototype[f] = function (l, o) { return real.call(this, l ?? "en", o); };
    }
    window.__waiting = 0;
    const ask = window.fetch;
    window.fetch = (...a) => { window.__waiting++; return ask(...a).finally(() => setTimeout(() => window.__waiting--, 50)); };
    const tags = new WeakMap(), urls = (window.__shots = {});
    const blob = Response.prototype.blob;
    Response.prototype.blob = async function () { const b = await blob.call(this); tags.set(b, { url: this.url, etag: this.headers.get("etag") ?? "" }); return b; };
    const make = URL.createObjectURL;
    URL.createObjectURL = (b) => { const u = make.call(URL, b); if (tags.has(b)) urls[u] = tags.get(b); return u; };
  })();`,
});

/** A step that finds nothing yet is tried again for a while: a page can draw its parts late. */
async function until(...call) {
  for (let i = 0; i < 20; i++) {
    if (await run(...call)) return true;
    await sleep(500);
  }
  return false;
}

/** An API token with a role for `as`, made when first needed and revoked at the end. */
const tokens = {};
async function api(method, path, body) {
  const a = await fetch(`${base}/api/v1${path}`, { method, headers: { Authorization: `Bearer ${process.env.ADMIN}`, "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
  if (!a.ok) throw new Error(`${method} ${path}: ${a.status}`);
  return a.status === 204 ? null : a.json().catch(() => null);
}
async function signInAs(role) {
  if (role === "nobody") return null;
  if (!role) return process.env.ADMIN;
  // Demo mode's own account, for a person's own pages.
  if (role === "demo") {
    const c = await api("POST", "/auth/login", { username: "demo", password: "demo" });
    return (await api("POST", "/auth/login/verify", { challenge: c.challenge, kind: "skip", code: "" })).token;
  }
  tokens[role] ??= await api("POST", "/api-tokens", { name: "Pictures", role, ttl_days: 1 });
  return tokens[role].token;
}

const LISTS = {
  device: ["/devices", (d) => d.hostname],
  policy: ["/policies", (p) => p.name],
  group: ["/device-groups", (g) => g.name],
  ugroup: ["/user-groups", (g) => g.name],
  app: ["/apps", (a) => a.name],
  user: ["/end-users", (u) => u.name ?? u.display_name],
};
const known = {};
async function route(text) {
  let r = text;
  for (const [whole, kind, name] of text.matchAll(/\{(\w+):([^}]+)\}/g)) {
    const [path, label] = LISTS[kind];
    if (!known[kind]) {
      const j = await api("GET", `${path}?limit=500`);
      known[kind] = Array.isArray(j) ? j : j.items;
    }
    // An app that several platforms have is named with its platform: {app:Firefox (windows)}.
    const hit = known[kind].find((x) => label(x) === name || `${label(x)} (${x.platform})` === name);
    if (!hit) throw new Error(`no ${kind} named ${name} on this server`);
    r = r.replace(whole, hit.id);
  }
  return r;
}

// The helpers below run in the page.
const find = (text, within, exact) => {
  const area = within
    ? [...document.querySelectorAll("tr, li, section, fieldset, details, article, .card, dialog, [role=dialog]")].filter((e) => e.textContent.includes(within)).sort((a, b) => a.textContent.length - b.textContent.length)
    : [document.querySelector("dialog[open], [role=dialog]"), document.querySelector("main"), document.body].filter(Boolean);
  const name = (e) => (e.getAttribute("aria-label") ?? "").trim() || e.textContent.trim();
  for (const tags of ["button, a, summary, [role=tab], [role=option]", "label, li, tr.click, td, h2, h3"]) {
    for (const a of area) {
      const els = [...a.querySelectorAll(tags)].filter((e) => e.getClientRects().length > 0);
      const e = els.find((x) => name(x) === text || x.textContent.trim() === text) ?? (exact ? undefined : els.find((x) => x.textContent.includes(text)));
      if (e) {
        e.scrollIntoView({ block: "nearest" });
        e.click();
        return true;
      }
    }
  }
  return false;
};
const field = (label, value, only) => {
  const named = (x) => [x.getAttribute("aria-label"), x.placeholder, x.id && document.querySelector(`label[for="${CSS.escape(x.id)}"]`)?.textContent, x.closest("label")?.textContent, x.closest(".field")?.querySelector("label, .label")?.textContent].filter(Boolean).join(" ");
  // In an open dialog first: the page behind it may have a field of the same name.
  const area = document.querySelector("dialog[open], [role=dialog]") ?? document;
  const all = [...area.querySelectorAll(only ?? "input, textarea, select")].filter((x) => x.getClientRects().length > 0 && named(x).includes(label));
  // An option by its words, or by its words before a count: "winget community (16,711 apps)".
  const option = (x) => [...x.options].find((o) => o.value === value || o.text.trim() === value) ?? [...x.options].find((o) => o.text.trim().startsWith(value + " ("));
  const e = all.find((x) => (x.tagName === "SELECT" ? option(x) : true));
  if (!e) return false;
  e.focus();
  const v = e.tagName === "SELECT" ? option(e).value : value;
  const proto = { SELECT: HTMLSelectElement, TEXTAREA: HTMLTextAreaElement, INPUT: HTMLInputElement }[e.tagName].prototype;
  Object.getOwnPropertyDescriptor(proto, "value").set.call(e, v);
  e.dispatchEvent(new Event(e.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
  return true;
};
const check = (rows) => {
  const box = (text) => [...document.querySelectorAll("tr, li, label")].filter((e) => e.textContent.includes(text)).map((e) => e.querySelector("input[type=checkbox]")).findLast(Boolean);
  if (!rows.every(box)) return false;
  // Ticking one draws the list again, so each is looked up anew.
  for (const text of rows) box(text).click();
  return true;
};
const scroll = (text) => {
  const all = [...document.querySelectorAll("h1, h2, h3, h4, legend, summary, label, th, strong, td, p")].filter((x) => x.getClientRects().length > 0);
  const h = all.find((x) => x.textContent.trim() === text) ?? all.find((x) => x.textContent.includes(text));
  if (!h) return false;
  h.scrollIntoView({ block: "start" });
  // Leave some air above, also under a header that stays in place.
  let p = h.parentElement;
  while (p && p.scrollTop === 0) p = p.parentElement;
  (p ?? document.scrollingElement).scrollTop -= 24;
  return true;
};
const box = (text) => {
  const s = [...document.querySelectorAll("section, fieldset, dialog, .card")].filter((x) => x.getClientRects().length > 0 && [...x.querySelectorAll("h1, h2, h3, legend")].some((h) => h.textContent.includes(text))).sort((a, b) => a.textContent.length - b.textContent.length)[0];
  if (!s) return null;
  const r = s.getBoundingClientRect();
  return { x: Math.max(0, r.x + scrollX - 8), y: Math.max(0, r.y + scrollY - 8), width: r.width + 16, height: r.height + 16, scale: 1 };
};
/** What is wrong with the page as it stands: nothing, or the reasons in words. */
const faults = (see, standIns) => {
  const text = document.body.innerText;
  const bad = [];
  if (/Loading(…|\.\.\.)/.test(text)) bad.push("still loading");
  if (see && !text.includes(see)) bad.push(`"${see}" is not shown`);
  const inSight = (e) => {
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth;
  };
  for (const e of document.querySelectorAll(".error, [role=alert].bad")) if (inSight(e)) bad.push(`error shown: ${e.textContent.trim().slice(0, 120)}`);
  for (const i of document.querySelectorAll("img")) {
    if (!inSight(i)) continue;
    const near = (i.closest("tr, li, a, button") ?? i.parentElement)?.textContent.trim().slice(0, 40);
    if (!i.complete || i.naturalWidth === 0) bad.push(`picture not loaded: ${near}`);
    const from = window.__shots[i.src];
    if (!standIns && i.classList.contains("app-icon") && from && !/^(W\/)?"?[0-9a-f]{64}/.test(from.etag) && !/\/content\/images\//.test(from.url)) bad.push(`stand-in icon (${from.etag || "no ETag"}): ${near}`);
  }
  if (!standIns) for (const s of document.querySelectorAll("svg.lucide-app-window")) if (inSight(s) && s.closest("main, dialog") && s.closest("td, li, h1") && !s.closest("li")?.textContent.trim().startsWith("Programs")) bad.push(`no icon: ${(s.closest("tr, li") ?? s.parentElement).textContent.trim().slice(0, 40)}`);
  return [...new Set(bad)];
};

let failed = 0;
for (const s of shots) {
  const bad = [];
  let clip;
  try {
    const [width, height] = s.size ?? [1280, 860];
    const phone = width < 700;
    await cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: phone ? 2 : 1, mobile: phone });
    await cdp("Page.navigate", { url: `${base}/#/${await route(s.route)}` });
    // Let the fragment navigation commit first, or the reload can land on the old address.
    await sleep(400);
    await run((t) => (t ? sessionStorage.setItem("mydm.token", t) : sessionStorage.removeItem("mydm.token")), await signInAs(s.as));
    await cdp("Page.reload", { ignoreCache: false });
    await sleep(1500);
    const settle = async () => {
      // Quiet: nothing asked of the server and nothing loading, twice in a row.
      for (let i = 0, quiet = 0; i < 80 && quiet < 2; i++) {
        const busy = await run(() => window.__waiting > 0 || /Loading(…|\.\.\.| )/.test(document.body.innerText) || !document.querySelector("main, form"));
        quiet = busy ? 0 : quiet + 1;
        await sleep(300);
      }
    };
    await settle();
    for (const step of s.steps ?? []) {
      let ok = true;
      if (step.click) ok = await until(find, step.click, step.in ?? "", !!step.exact);
      if (step.check) ok = await until(check, step.check);
      if (step.type) ok = await until(field, ...step.type, "input, textarea");
      if (step.select) ok = await until(field, ...step.select, "select");
      if (step.file) {
        // A sample file from the folder FILES, into the file field of the section with this heading.
        const [heading, name] = step.file;
        const e = await cdp("Runtime.evaluate", {
          expression: `[...document.querySelectorAll("section, fieldset, dialog, .card")].filter((x) => [...x.querySelectorAll("h1, h2, h3, legend")].some((h) => h.textContent.includes(${JSON.stringify(heading)}))).sort((a, b) => a.textContent.length - b.textContent.length)[0]?.querySelector("input[type=file]")`,
        });
        ok = !!e.result?.result?.objectId;
        if (ok) await cdp("DOM.setFileInputFiles", { files: [resolve(process.env.FILES ?? ".", name)], objectId: e.result.result.objectId });
      }
      if (step.focus) {
        // A real click, for lists that open when their field is clicked.
        const at = await run((label) => {
          const e = [...document.querySelectorAll("input, button, select")].find((x) => x.getClientRects().length > 0 && [x.getAttribute("aria-label"), x.placeholder, x.closest("label, .field, .setting, .row")?.textContent].join(" ").includes(label));
          const r = e?.getBoundingClientRect();
          return r && [r.x + r.width / 2, r.y + r.height / 2];
        }, step.focus);
        ok = !!at;
        if (at) for (const type of ["mousePressed", "mouseReleased"]) await cdp("Input.dispatchMouseEvent", { type, x: at[0], y: at[1], button: "left", clickCount: 1 });
      }
      if (step.key) {
        const code = { Enter: 13, Escape: 27, Tab: 9, ArrowDown: 40 }[step.key];
        for (const type of ["keyDown", "keyUp"]) await cdp("Input.dispatchKeyEvent", { type, key: step.key, code: step.key, windowsVirtualKeyCode: code, text: step.key === "Enter" && type === "keyDown" ? "\r" : undefined });
      }
      if (step.top) await run(() => scrollTo(0, 0));
      if (step.scroll) ok = await until(scroll, step.scroll);
      if (typeof step.wait === "number") await sleep(step.wait);
      if (typeof step.wait === "string") {
        ok = false;
        for (let i = 0; i < 120 && !ok; i++) {
          ok = await run((t) => document.body.innerText.includes(t), step.wait);
          if (!ok) await sleep(500);
        }
      }
      if (step.clip) {
        clip = await run(box, step.clip);
        ok = !!clip;
      }
      if (!ok) bad.push(`step not possible: ${JSON.stringify(step)}`);
      await sleep(600);
      await settle();
    }
    // Icons come one by one after the page: give them a moment before judging.
    let now = [];
    for (let i = 0; i < 20; i++) {
      now = await run(faults, s.see ?? "", s.standIns ?? "");
      if (!now?.length) break;
      await sleep(500);
    }
    bad.push(...(now ?? ["the page did not answer"]));
  } catch (e) {
    bad.push(String(e.message ?? e));
  }
  const shot = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: !!clip, ...(clip ? { clip } : {}) });
  // A refused picture is kept beside the good ones under another name, to see what was wrong.
  writeFileSync(join(out, `${bad.length ? "refused-" : ""}${s.name}.png`), Buffer.from(shot.result.data, "base64"));
  console.log(bad.length ? `REFUSED ${s.name}: ${bad.join("; ")}` : `saved ${s.name}`);
  if (bad.length) failed++;
}
for (const t of Object.values(tokens)) await api("DELETE", `/api-tokens/${t.api_token.id}`);
await close();
console.log(`${shots.length - failed} of ${shots.length} pictures taken`);
process.exit(failed ? 1 : 0);
