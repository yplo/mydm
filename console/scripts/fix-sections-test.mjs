// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: follows the Fix it links of the upgrade checks in a headless browser and fixes what they
// name (docs/design/key-setup-and-upgrade-wizards.md, "Fix it sections"). Runs after
// key-setup-test.mjs, against the same server and with the same OUT folder and KIT_PASSPHRASE. It
// renames the organization, so the certificate authorities no longer name it, and signs new ones with
// the kit; then it opens the emergency account's form without sending it.
//
//   BROWSER=".../msedge.exe" CONSOLE_URL=http://localhost:24540 ADMIN=<token> KIT_PASSPHRASE=<16+ chars> \
//     OUT=<folder> node scripts/fix-sections-test.mjs
import { readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { openConsole } from "./browser.mjs";

const pass = process.env.KIT_PASSPHRASE;
if (!pass || pass.length < 16) throw new Error("set KIT_PASSPHRASE (16 characters or more)");
const token = process.env.ADMIN;
const { cdp, sleep, base, out, close } = await openConsole();
const dir = resolve(out);
let failed = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed++;
  return !!ok;
};
const js = async (expression) => {
  const r = (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result;
  if (r?.exceptionDetails) throw new Error(`${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text} in ${expression.slice(0, 120)}`);
  return r?.result?.value;
};
const shot = async (name) => {
  const r = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  writeFileSync(join(dir, name + ".png"), Buffer.from(r.result.data, "base64"));
};
const waitFor = async (what, cond, secs = 30) => {
  for (const end = Date.now() + secs * 1000; Date.now() < end; await sleep(400)) if (await cond()) return check(true, what);
  check(false, what);
  console.log((await js("document.querySelector('main')?.innerText"))?.slice(0, 3000));
  throw new Error("stopped: " + what);
};
const api = async (method, path, body) => {
  const r = await fetch(`${base}/api/v1${path}`, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: body && JSON.stringify(body) });
  const text = await r.text();
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
};
const upgradeCheck = async (id) => (await api("GET", "/upgrade")).checks.find((c) => c.id === id);
const open = async (route) => {
  await cdp("Page.navigate", { url: `${base}/#/${route}` });
  await sleep(300);
  await cdp("Page.reload", { ignoreCache: true });
};
/** Clicks a check's link in the list, as a person does, and waits for its section at the top. */
const follow = async (id) => {
  const { link } = await upgradeCheck(id);
  await open("settings/upgrade");
  const a = `document.querySelector('main ul.checks a[href=${JSON.stringify(link)}]')`;
  await waitFor(`${id}: the list links to ${link}`, () => js(`!!${a}`));
  await js(`${a}.click()`);
  await waitFor(`${id}: its section is in sight`, () => js(`(() => { const r = document.getElementById('fix-${id}')?.getBoundingClientRect(); return !!r && r.top >= 0 && r.top < innerHeight / 2; })()`));
};
const press = (id, text) => js(`(() => { const b = [...document.querySelectorAll('#fix-${id} button')].find((x) => x.textContent.trim() === ${JSON.stringify(text)} && !x.disabled); b?.click(); return !!b; })()`);

try {
  const org = `Example ${Date.now() % 10000} Ltd`;
  await api("PATCH", "/settings", { values: { "branding.organization": org } });
  await waitFor("the certificate authorities no longer name the organization", async () => (await upgradeCheck("ca_names")).state === "needs_attention");
  await open("settings/upgrade");
  await waitFor("the list of checks", () => js(`!!document.querySelector('main ul.checks')`));
  await sleep(800);
  await shot("fix-1-list");

  await follow("ca_names");
  await sleep(800);
  await shot("fix-2-ca-names");
  const roles = (await upgradeCheck("ca_names")).fix.intermediates.length;
  await waitFor("ca_names: Fix it is pressed", () => press("ca_names", "Fix it"));
  await waitFor("ca_names: it asks for the kit", () => js(`!!document.querySelector('#fix-ca_names input[accept=".age"]')`), 90);
  const pending = (await api("GET", "/pki")).authorities.filter((c) => c.status === "pending");
  check(pending.length === roles, `one request for each of the ${roles} intermediates`);
  await sleep(500);
  await shot("fix-3-ca-names-kit");
  // Leaving and pressing again makes no second request.
  await follow("ca_names");
  await waitFor("ca_names: Fix it is pressed again", () => press("ca_names", "Fix it"));
  await waitFor("ca_names: it asks for the kit again", () => js(`!!document.querySelector('#fix-ca_names input[accept=".age"]')`));
  check((await api("GET", "/pki")).authorities.filter((c) => c.status === "pending").length === roles, "no request is made twice");
  const kit = join(dir, readdirSync(dir).filter((f) => f.endsWith(".age")).sort().at(-1));
  const doc = await cdp("DOM.getDocument", {});
  const node = await cdp("DOM.querySelector", { nodeId: doc.result.root.nodeId, selector: '#fix-ca_names input[accept=".age"]' });
  await cdp("DOM.setFileInputFiles", { nodeId: node.result.nodeId, files: [kit] });
  await js(`(() => { const el = document.querySelector('#fix-ca_names input[type="password"]');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, ${JSON.stringify(pass)});
    el.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await sleep(300);
  check(await press("ca_names", "Open the kit and sign"), "ca_names: the kit is opened");
  await waitFor("ca_names: the check passes", async () => (await upgradeCheck("ca_names")).state === "ok", 120);
  await waitFor("ca_names: the section says it is fixed", () => js(`!!document.getElementById('fix-ca_names')?.innerText.includes('This is fixed.')`));
  await sleep(500);
  await shot("fix-4-ca-names-fixed");

  await follow("break_glass");
  await sleep(500);
  await shot("fix-5-emergency-account");
  await waitFor("break_glass: Fix it is pressed", () => press("break_glass", "Fix it"));
  await waitFor("break_glass: the form is open and in sight", () => js(`(() => { const e = document.getElementById('emergency-account'); const b = [...(e?.querySelectorAll('button') ?? [])].find((x) => x.textContent.trim() === 'Make the account'); const r = b?.getBoundingClientRect(); return !!r && r.top > 0 && r.bottom < innerHeight; })()`));
  await sleep(500);
  check(await js("document.documentElement.scrollWidth <= innerWidth"), "break_glass: the form fits the page");
  await shot("fix-6-emergency-account-form");
} finally {
  await close();
}
process.exit(failed ? 1 : 0);
