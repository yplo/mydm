// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: a server whose root CA was made on the command line gets a recovery kit from its key files
// (`mydmctl keytool kit-make`), and the kit signs in a headless browser: every certificate authority
// again and a new one, then the next root (docs/design/key-setup-and-upgrade-wizards.md). First a kit
// of another server is refused. Start the lab with key files already in its folder, best made by the
// mydmctl the real server's were made with:
//
//   keytool root-new --version 1 --out .lab-kitmake/root-1.json, ca-root-new ... --out .lab-kitmake/root-ca.json
//   IMAGE=<mdm image> sh server/deploy/lab.sh up kitmake
//   BROWSER=".../msedge.exe" CONSOLE_URL=http://localhost:25340 ADMIN=<token> KIT=<the made kit> \
//     OTHER_KIT=<a kit of another server> KIT_PASSPHRASE=<16+ chars, of both> TLS=127.0.0.1:25343 OUT=<folder> \
//     OPENSSL=<openssl> [NEW_TEXT=1: the console names the other server] node scripts/kit-make-test.mjs
import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { openConsole } from "./browser.mjs";

const { KIT, OTHER_KIT, KIT_PASSPHRASE: pass, ADMIN: token, TLS } = process.env;
if (!KIT || !OTHER_KIT || !pass || !TLS) throw new Error("set KIT, OTHER_KIT, KIT_PASSPHRASE and TLS");
const { cdp, sleep, base, out, close } = await openConsole();
const dir = resolve(out);
let failed = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed++;
};
const js = async (expression) => {
  const r = (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result;
  if (r?.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r?.result?.value;
};
const shot = async (name) => {
  const r = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
  writeFileSync(join(dir, name + ".png"), Buffer.from(r.result.data, "base64"));
};
const waitFor = async (what, cond, secs = 60) => {
  for (const end = Date.now() + secs * 1000; Date.now() < end; await sleep(500)) {
    const v = await cond();
    if (v) return v;
  }
  check(false, what);
  console.log((await js("document.querySelector('main')?.innerText"))?.slice(0, 2000));
  throw new Error("stopped: " + what);
};
const api = async (method, path, body) => {
  const r = await fetch(`${base}/api/v1${path}`, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: body && JSON.stringify(body) });
  const text = await r.text();
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
};
const cas = async () => (await api("GET", "/pki")).authorities;
const SECTION = `[...document.querySelectorAll('main section')].find((x) => x.querySelector('h2')?.textContent.trim() === 'Certificate authorities')`;
const has = (text) => js(`!!${SECTION}?.innerText.includes(${JSON.stringify(text)})`);
const click = async (text) => {
  await waitFor(`the button ${text}`, () => js(`(() => { const b = [...(${SECTION})?.querySelectorAll('button') ?? []].find((x) => x.textContent.trim().startsWith(${JSON.stringify(text)}) && !x.disabled); if (!b) return false; b.click(); return true; })()`), 30);
  await sleep(300);
};
const fill = (n, value) =>
  js(`(() => { const el = [...${SECTION}.querySelectorAll('input[type="password"]')][${n}];
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
const load = async () => {
  await cdp("Page.navigate", { url: `${base}/#/settings/cert-authorities` });
  await cdp("Page.reload", { ignoreCache: true });
  await waitFor("the certificate authorities", () => has("Root keys in your recovery kit"));
};
const openKit = async (kit, label) => {
  await waitFor("the kit's file field", () => js(`!!${SECTION}?.querySelector('input[accept=".age"]')`));
  const doc = await cdp("DOM.getDocument", {});
  const node = await cdp("DOM.querySelector", { nodeId: doc.result.root.nodeId, selector: 'main input[accept=".age"]' });
  await cdp("DOM.setFileInputFiles", { nodeId: node.result.nodeId, files: [resolve(kit)] });
  await fill(0, pass);
  await click(label);
};

try {
  await cdp("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dir });
  const before = await cas();
  const root = before.find((c) => c.role === "root" && c.status === "active");
  const rootKey = new X509Certificate(root.cert_pem).publicKey;
  console.log(`root CA ${root.cert_sha256} (${rootKey.asymmetricKeyDetails.namedCurve})`);
  const again = before.filter((c) => c.role !== "root" && c.status === "active").map((c) => c.role);
  check(again.length >= 2, `in use, signed on the command line: ${again.join(", ")}`);

  console.log("== requests: every authority again, and one the server never had");
  const roles = [...new Set([...again, "edge"])];
  const requests = [];
  for (const role of roles) requests.push((await api("POST", "/pki/intermediates", { role, key_type: "ecdsa-p384" })).id);
  await load();

  console.log("== a kit of another server");
  await click("Sign ");
  await openKit(OTHER_KIT, "Open the kit and sign");
  await waitFor("it is refused", () => has("This kit doesn't hold the root CA in use"), 60);
  check((await cas()).filter((c) => requests.includes(c.id)).every((c) => c.status === "pending"), "nothing was signed with it");
  if (process.env.NEW_TEXT === "1") {
    check(await has("The kit you opened was made for Another Server"), "the page says which server it was made for");
    check(await has("mydmctl keytool kit-make"), "and how to make a kit from key files");
  }
  await shot("kit-make-1-other-server");

  console.log("== the kit made from the key files");
  await openKit(KIT, "Open the kit and sign");
  await waitFor("every request is signed and in use", async () => (await cas()).filter((c) => requests.includes(c.id)).every((c) => c.status === "active"), 120);
  for (const c of (await cas()).filter((c) => requests.includes(c.id))) {
    check(new X509Certificate(c.cert_pem).verify(rootKey), `${c.role}: accepted by the server, signed by its root CA`);
  }
  check(!(await cas()).some((c) => c.status === "pending"), "no request is left");
  await load();
  await shot("kit-make-2-signed");

  console.log("== the server uses the new authority");
  const tls = (await cas()).find((c) => c.role === "server_tls" && c.status === "active" && requests.includes(c.id));
  await waitFor("its own certificate comes from the new server TLS authority", () => {
    const r = spawnSync(process.env.OPENSSL ?? "openssl", ["s_client", "-connect", TLS, "-showcerts"], { input: "", encoding: "utf8", timeout: 20_000 });
    const chain = (r.stdout?.match(/-----BEGIN CERTIFICATE-----[^]*?-----END CERTIFICATE-----/g) ?? []).map((c) => new X509Certificate(c));
    return chain.length > 1 && chain[0].verify(new X509Certificate(tls.cert_pem).publicKey) && new X509Certificate(tls.cert_pem).verify(rootKey);
  }, 180);
  check(true, "its own certificate comes from the new server TLS authority");

  console.log("== the next root from the same kit");
  await click("Make the next root");
  await openKit(KIT, "Open the kit");
  await waitFor("the new kit's passphrase", () => has("Choose a passphrase for the new kit"));
  await fill(0, pass);
  await fill(1, pass);
  const had = new Set(readdirSync(dir));
  await click("Make the next root and download the new kit");
  const kit2 = await waitFor("the new kit is saved", () => readdirSync(dir).find((f) => !had.has(f) && f.endsWith(".age")));
  await openKit(join(dir, kit2), "Check the kit and register the next root");
  const next = await waitFor("the next root is registered", async () => (await cas()).find((c) => c.role === "root" && c.status === "next"), 60);
  check(new X509Certificate(next.cross_cert_pem).verify(rootKey), `the next root (${new X509Certificate(next.cert_pem).publicKey.asymmetricKeyDetails.namedCurve}) carries the old root's signature`);
} finally {
  await close();
}
console.log(failed ? `${failed} FAILED` : "all passed");
process.exit(failed ? 1 : 0);
