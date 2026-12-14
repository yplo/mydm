// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: runs the console's Key setup page in a headless browser against a server without keys
// (sh server/deploy/lab.sh up <topic> with KEYS=none), as an Owner would: makes the keys, saves the
// recovery kit, opens it again and registers everything, then checks the server's answer
// (docs/design/key-setup-and-upgrade-wizards.md). The kit and its passphrase are test values.
//
//   BROWSER=".../msedge.exe" CONSOLE_URL=http://localhost:19060 ADMIN=<token> KIT_PASSPHRASE=<16+ chars> \
//     OUT=<folder for the kit and screenshots> node scripts/key-setup-test.mjs
import { readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { openConsole } from "./browser.mjs";

const pass = process.env.KIT_PASSPHRASE;
if (!pass || pass.length < 16) throw new Error("set KIT_PASSPHRASE (16 characters or more)");
const { cdp, sleep, base, out, close } = await openConsole();
const dir = resolve(out);
let failed = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed++;
};
const js = async (expression) => (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;
const shot = async (name) => {
  const r = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
  writeFileSync(join(dir, name + ".png"), Buffer.from(r.result.data, "base64"));
};
// React keeps its own copy of an input's value: set it through the native setter, then tell React.
const fill = (selector, value) =>
  js(`(() => { const el = [...document.querySelectorAll('main section')].find((x) => x.querySelector('h2')?.textContent.trim() === 'Key setup').querySelectorAll('input')[${selector}];
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
const click = (text) =>
  js(`(() => { const b = [...[...document.querySelectorAll('main section')].find((x) => x.querySelector('h2')?.textContent.trim() === 'Key setup').querySelectorAll('button')].find((x) => x.textContent.trim() === ${JSON.stringify(text)});
    if (!b || b.disabled) return false; b.click(); return true; })()`);
const state = () => js(`fetch('/api/v1/key-setup', { headers: { authorization: 'Bearer ' + sessionStorage.getItem('mydm.token') } }).then((r) => r.json())`);
const waitFor = async (what, cond, secs = 60) => {
  for (let i = 0; i < secs * 2; i++) {
    if (await cond()) return true;
    await sleep(500);
  }
  check(false, what);
  console.log((await js("document.body.innerText"))?.slice(0, 1500));
  throw new Error("stopped: " + what);
};

try {
  await cdp("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dir });
  const before = await state();
  check(before && before.complete === false, "the server starts without keys");
  await cdp("Page.navigate", { url: `${base}/#/settings/key-setup` });
  // Only a hash changed: load the page again so the console starts signed in.
  await cdp("Page.reload", { ignoreCache: true });
  await waitFor("the page offers to make the keys", () => js(`document.body.innerText.includes('Make the keys and download the kit')`));
  await shot("key-setup-1-start");

  // Inputs on the start form: organization, five CA boxes, release key box, passphrase twice.
  const inputs = await js(`[...[...document.querySelectorAll('main section')].find((x) => x.querySelector('h2')?.textContent.trim() === 'Key setup').querySelectorAll('input')].map((i) => i.type)`);
  const pw = inputs.map((t, i) => (t === "password" ? i : -1)).filter((i) => i >= 0);
  await fill(0, "Lab Org");
  await fill(pw[0], pass);
  await fill(pw[1], pass);
  const kits = () => readdirSync(dir).filter((f) => f.endsWith(".age"));
  for (const f of kits()) rmSync(join(dir, f));
  const had = 0;
  check(await click("Make the keys and download the kit"), "the keys are made");
  await waitFor("the recovery kit is saved", () => kits().length > had && !readdirSync(dir).some((f) => f.endsWith(".crdownload")));
  const kit = join(dir, kits().sort().at(-1));
  check((await state()).complete === false, "nothing is registered before the kit is checked");
  await shot("key-setup-2-check-kit");

  // Open the saved kit with a wrong passphrase first: refused, nothing sent.
  const doc = await cdp("DOM.getDocument", {});
  const node = await cdp("DOM.querySelector", { nodeId: doc.result.root.nodeId, selector: 'main input[type="file"]' });
  await cdp("DOM.setFileInputFiles", { nodeId: node.result.nodeId, files: [kit] });
  await fill(1, "not the passphrase at all");
  await click("Check the kit and register the keys");
  await sleep(4000);
  check(await js(`document.body.innerText.includes('wrong passphrase')`), "a wrong passphrase is refused");
  check((await state()).complete === false, "nothing is registered after a wrong passphrase");

  await fill(1, pass);
  check(await click("Check the kit and register the keys"), "the kit is checked");
  await waitFor("the server reports the key setup complete", async () => (await state())?.complete === true, 180);
  await waitFor("the page says the setup is done", () => js(`document.body.innerText.includes('Every key and certificate authority this server needs is in place.')`), 30);
  await shot("key-setup-3-done");
  const after = await state();
  console.log(JSON.stringify(after, null, 1));
  check(after.pin?.source === "database", "devices pin the root CA from the database");
} finally {
  await close();
}
process.exit(failed ? 1 : 0);
