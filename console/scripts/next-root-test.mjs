// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: replaces the root CA in a headless browser while a Linux agent stays connected
// (docs/design/root-ca-rotation.md "Build spec: the next root in the browser"). Runs after
// key-setup-test.mjs, against the same server and with the same OUT folder and KIT_PASSPHRASE:
// next root from the kit, new kit checked, the agent learns the root, switch, intermediates signed
// with the kit, old root retired. Also saves CA files in every format and checks them with OpenSSL,
// and looks for private keys in everything the page sent. The kits hold test keys only.
//
//   BROWSER=".../msedge.exe" CONSOLE_URL=http://localhost:22140 ADMIN=<token> KIT_PASSPHRASE=<16+ chars> \
//     OUT=<folder> AGENT=<container with /target/debug/mdm-agent> TLS=https://127.0.0.1:22143 \
//     OPENSSL=<openssl> node scripts/next-root-test.mjs
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { openConsole } from "./browser.mjs";

const pass = process.env.KIT_PASSPHRASE;
if (!pass || pass.length < 16) throw new Error("set KIT_PASSPHRASE (16 characters or more)");
const AGENT = process.env.AGENT ?? "mydm-lab-nextroot";
const TLS = process.env.TLS ?? "https://127.0.0.1:22143";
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
  const r = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
  writeFileSync(join(dir, name + ".png"), Buffer.from(r.result.data, "base64"));
};
const waitFor = async (what, cond, secs = 60) => {
  for (const end = Date.now() + secs * 1000; Date.now() < end; await sleep(500)) {
    const v = await cond();
    if (v) return v;
  }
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
const pki = () => api("GET", "/pki");
const rootsOf = (o, status) => o.authorities.filter((c) => c.role === "root" && (c.key_family ?? "ecdsa") === "ecdsa" && c.status === status);

/** Runs in the agent's container; `input` goes to its standard input, never on the command line. */
const inAgent = (cmd, input = "") => {
  const r = spawnSync("wsl", ["-d", process.env.MYDM_WSL ?? "podman-machine-default", "-u", "root", "--exec", "podman", "exec", "-i", AGENT, "sh", "-c", cmd], { input, encoding: "utf8", timeout: 180_000 });
  return { ok: r.status === 0, text: `${r.stdout}${r.stderr}`.trim() };
};
const D = "/tmp/nextroot-agent";
const agent = (args) => inAgent(`/target/debug/mdm-agent --dir ${D} ${args}`);
const syncs = (what) => {
  const r = agent("sync");
  if (!check(r.ok, what)) console.log(r.text.slice(-800));
};

// The page, by what a person sees: the Certificate authorities section.
const SECTION = `[...document.querySelectorAll('main section')].find((x) => x.querySelector('h2')?.textContent.trim() === 'Certificate authorities')`;
const has = (text) => js(`!!${SECTION}?.innerText.includes(${JSON.stringify(text)})`);
const click = async (text, within = SECTION) => {
  const ok = await waitFor(`the button ${text}`, () => js(`(() => { const b = [...(${within})?.querySelectorAll('button') ?? []].find((x) => x.textContent.trim().startsWith(${JSON.stringify(text)}) && !x.disabled); if (!b) return false; b.click(); return true; })()`), 30);
  await sleep(300);
  return ok;
};
const fill = (type, n, value) =>
  js(`(() => { const el = [...${SECTION}.querySelectorAll('input[type="${type}"]')][${n}];
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, ${JSON.stringify(value)});
    el.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
const load = async () => {
  await cdp("Page.navigate", { url: `${base}/#/settings/cert-authorities` });
  await cdp("Page.reload", { ignoreCache: true });
  await waitFor("the certificate authorities", () => has("Root keys in your recovery kit"));
};
const openKit = async (kit, label, passphrase = pass) => {
  await waitFor("the kit's file field", () => js(`!!${SECTION}?.querySelector('input[accept=".age"]')`));
  const doc = await cdp("DOM.getDocument", {});
  const node = await cdp("DOM.querySelector", { nodeId: doc.result.root.nodeId, selector: 'main input[accept=".age"]' });
  await cdp("DOM.setFileInputFiles", { nodeId: node.result.nodeId, files: [kit] });
  await fill("password", 0, passphrase);
  await click(label);
};
const files = () => readdirSync(dir);
/** The file a click saves. */
const saved = async (press) => {
  const before = new Set(files());
  await press();
  const f = await waitFor("a saved file", () => files().find((x) => !before.has(x) && !x.endsWith(".crdownload") && !x.endsWith(".tmp")), 60);
  return join(dir, f);
};

try {
  await cdp("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dir });
  await cdp("Page.enable");
  // Everything the page sends is kept for the check at the end; questions are answered with yes.
  await cdp("Page.addScriptToEvaluateOnNewDocument", {
    source: `window.confirm = () => true;
      const sent = (what, body) => sessionStorage.setItem('lab.sent', (sessionStorage.getItem('lab.sent') ?? '') + what + ' ' + (typeof body === 'string' ? body : body ? '[' + Object.prototype.toString.call(body) + ']' : '') + '\\n');
      const f = window.fetch; window.fetch = (u, o) => { sent('FETCH ' + (u.url ?? u), o?.body); return f(u, o); };
      const x = XMLHttpRequest.prototype.send; XMLHttpRequest.prototype.send = function (b) { sent('XHR', b); return x.call(this, b); };
      const b = navigator.sendBeacon?.bind(navigator); if (b) navigator.sendBeacon = (u, d) => { sent('BEACON ' + u, d); return b(u, d); };`,
  });

  const kit1 = join(dir, files().filter((f) => f.endsWith(".age")).sort().at(-1));
  const old = rootsOf(await pki(), "active")[0];
  check(old, "the key setup's root CA is in use");

  console.log("== a Linux agent that pins it");
  const group = await api("POST", "/device-groups", { name: `next-root-${Date.now()}` });
  const enroll = await api("POST", "/enrollment-tokens", { platform: "linux", device_group_id: group.id });
  inAgent(`rm -rf ${D}; mkdir -p ${D}; umask 077; cat > /tmp/nextroot.token`, enroll.token);
  const e = agent(`enroll --server ${TLS} --token-file /tmp/nextroot.token --ca-sha256 ${old.cert_sha256}`);
  inAgent("rm -f /tmp/nextroot.token");
  if (!check(e.ok, "the agent enrolls with the old root's pin")) throw new Error(e.text.slice(-1500));
  syncs("it syncs");

  console.log("== CA files");
  await load();
  await click("Root keys in your recovery kit");
  await openKit(kit1, "Open the kit", "not the passphrase at all");
  await waitFor("a wrong passphrase is refused", () => has("wrong passphrase"), 60);
  check(true, "a wrong passphrase is refused");
  await openKit(kit1, "Open the kit");
  await waitFor("the kit's root keys", () => has("Show the private key"));
  check(!(await has("BEGIN PRIVATE KEY")), "no private key is shown before it is asked for");
  const BOX = `[...${SECTION}.querySelectorAll('fieldset')].find((x) => x.querySelector('legend')?.textContent.includes('${old.cert_sha256.slice(0, 12)}'))`;
  await click("Show the private key", BOX);
  const texts = await js(`[...${BOX}.querySelectorAll('pre')].map((p) => p.textContent)`);
  const keyPem = texts.find((x) => x.includes("PRIVATE KEY")) ?? "";
  const certPem = texts.find((x) => x.includes("BEGIN CERTIFICATE")) ?? "";
  check(new X509Certificate(certPem).checkPrivateKey(createPrivateKey(keyPem)), "the key shown as PEM belongs to the certificate shown");
  check(keyPem.trim().split("\n").every((l) => l.length <= 64), "PEM has lines of 64 characters");
  const sha = (b) => createHash("sha256").update(b).digest("hex");
  for (const kind of ["PEM", "CER", "DER"]) {
    const b = readFileSync(await saved(() => click(kind, BOX)));
    check(sha(new X509Certificate(b).raw) === old.cert_sha256 && (kind === "PEM") === b.toString("latin1").startsWith("-----"), `the ${kind} file is the same certificate`);
  }
  const both = readFileSync(await saved(() => click("Certificate and key (PEM)", BOX)), "utf8");
  check(both.includes("BEGIN CERTIFICATE") && both.includes("PRIVATE KEY"), "one PEM file holds the certificate and its key");
  await js(`(() => { const el = ${BOX}.querySelector('input[type="password"]');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, ${JSON.stringify(pass)});
    el.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  const p12 = await saved(() => click("Certificate and key (P12)", BOX));
  const o = spawnSync(process.env.OPENSSL ?? "openssl", ["pkcs12", "-in", p12, "-passin", "env:P12PASS", "-nodes"], { env: { ...process.env, P12PASS: pass }, encoding: "utf8" });
  const c12 = /-----BEGIN CERTIFICATE-----[^]*?-----END CERTIFICATE-----/.exec(o.stdout)?.[0];
  if (!check(c12 && sha(new X509Certificate(c12).raw) === old.cert_sha256 && o.stdout.includes("PRIVATE KEY"), "OpenSSL opens the P12 file")) console.log(o.stderr);

  console.log("== the next root");
  await load();
  await click("Make the next root");
  await waitFor("the choice of root or the kit field", () => js(`!!${SECTION}?.querySelector('input[accept=".age"]')`));
  // Key setup made an RSA root too: choose the ECDSA one.
  await js(`(() => { const s = [...${SECTION}.querySelectorAll('select')].find((x) => [...x.options].some((o) => o.textContent.includes('ECDSA ·'))); if (!s) return;
    s.value = [...s.options].find((o) => o.textContent.includes('ECDSA ·')).value; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await openKit(kit1, "Open the kit");
  await waitFor("the new kit's passphrase", () => has("Choose a passphrase for the new kit"));
  await fill("password", 0, pass);
  await fill("password", 1, pass);
  await shot("next-root-1-new-kit");
  const kit2 = await saved(() => click("Make the next root and download the new kit"));
  check(kit2.endsWith(".age"), "the new kit is saved");
  check(rootsOf(await pki(), "next").length === 0, "nothing is registered before the new kit is checked");
  await openKit(kit1, "Check the kit and register the next root");
  await waitFor("the old kit is refused", () => has("This file holds other keys"));
  check(rootsOf(await pki(), "next").length === 0, "the old kit doesn't pass for the new one");
  await openKit(kit2, "Check the kit and register the next root");
  const next = await waitFor("the next root is registered", async () => rootsOf(await pki(), "next")[0], 120);
  check(next.cross_cert_pem, "with the old root's signature");
  await waitFor("the page shows it as announced", () => has("The next root is announced"));
  await shot("next-root-2-announced");

  console.log("== devices learn it");
  syncs("the agent syncs");
  syncs("and reports the list it holds");
  check(await waitFor("the device count", async () => (await pki()).rotation.devices.current >= 1, 30), "the server counts it as knowing the next root");

  console.log("== switch");
  await load();
  await click("Switch to it");
  await waitFor("the switch", async () => rootsOf(await pki(), "active").some((r) => r.id === next.id), 30);
  const roles = (await pki()).rotation.signed_by.filter((s) => s.root_id === old.id).map((s) => s.intermediate_id);
  const all = (await pki()).authorities;
  for (const id of roles) await api("POST", "/pki/intermediates", { role: all.find((c) => c.id === id).role, key_type: "ecdsa-p384" });
  await load();
  await click("Sign ");
  await openKit(kit2, "Open the kit and sign");
  await waitFor("every intermediate is signed by the new root", async () => {
    const p = await pki();
    return !p.authorities.some((c) => c.status === "pending") && !p.rotation.signed_by.some((s) => s.root_id === old.id);
  }, 120);
  check(true, `${roles.length} intermediates signed in the browser`);
  await shot("next-root-3-signed");
  syncs("the agent syncs after the switch");

  console.log("== retire the old root");
  await load();
  await click("Retire");
  await waitFor("the old root is retired", async () => !rootsOf(await pki(), "retiring").length, 30);
  syncs("the agent syncs without the old root");
  // The server's own certificate follows its new intermediate within a minute.
  await waitFor("the server's certificate from the new root", async () => {
    const r = spawnSync(process.env.OPENSSL ?? "openssl", ["s_client", "-connect", new URL(TLS).host, "-showcerts"], { input: "", encoding: "utf8", timeout: 20_000 });
    const chain = r.stdout.match(/-----BEGIN CERTIFICATE-----[^]*?-----END CERTIFICATE-----/g) ?? [];
    const root = new X509Certificate(next.cert_pem);
    return chain.some((c) => new X509Certificate(c).verify(root.publicKey));
  }, 180);
  syncs("and with the server's certificate from the new root");

  console.log("== what the page sent");
  const sent = (await js("sessionStorage.getItem('lab.sent')")) ?? "";
  check(sent.includes("/pki/roots") && sent.includes("BEGIN CERTIFICATE"), "its requests were recorded");
  const raw = createPrivateKey(keyPem).export({ type: "pkcs8", format: "der" });
  const secrets = [raw.toString("base64url").slice(0, 60), raw.toString("base64").slice(0, 60), raw.toString("hex").slice(0, 60), createPrivateKey(keyPem).export({ format: "jwk" }).d];
  check(!/PRIVATE KEY/.test(sent) && !secrets.some((s) => sent.includes(s)) && !sent.includes(pass), "no private key and no passphrase in any of them");
  check(!/\[\[object/.test(sent), "and no file was sent");
} finally {
  await close();
  inAgent(`rm -rf ${D}`);
  // Root keys in the clear: test keys, but never left lying about.
  for (const f of files().filter((x) => /with-key|\.p12$/.test(x))) writeFileSync(join(dir, f), "");
}
process.exit(failed ? 1 : 0);
