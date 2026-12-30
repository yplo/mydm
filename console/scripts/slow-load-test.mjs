// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Lab only: what the console shows while the admin API answers late, and while the server is gone
// (src/serverWatch.ts). Pauses mdm-api in the container of lab `slowload` (or LAB_CONTAINER) with a
// signal, so nothing restarts, exactly like a server that is short of memory. Prints a timeline and
// takes pictures.
//   python server/deploy/lab-tunnel.py 25540,25541 sh server/deploy/lab.sh up slowload
//   BROWSER=<msedge.exe> ADMIN=<token> CONSOLE_URL=http://127.0.0.1:25540 OUT=<folder> node console/scripts/slow-load-test.mjs
// EXPECT=old only prints what a console before 30 Dec 2026 does.
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { openConsole } from "./browser.mjs";

const name = process.env.LAB_CONTAINER ?? "mydm-lab-slowload";
const old = process.env.EXPECT === "old";
const podman = (...a) => execFileSync("wsl.exe", ["-d", process.env.MYDM_WSL ?? "podman-machine-default", "-u", "root", "--exec", "podman", ...a], { encoding: "utf8" });
const signal = (s) => podman("exec", name, "sh", "-c", `for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = mdm-api ] && kill -${s} "\${p#/proc/}"; done; true`);

const { cdp, sleep, base, out, close } = await openConsole();
const js = async (expression) => (await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result?.result?.value;
const shot = async (file) => writeFileSync(join(out, file + ".png"), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).result.data, "base64"));
const LOOK = `({ overlay: document.querySelector(".server-down h2")?.textContent ?? "", note: document.querySelector(".loading-pill")?.textContent ?? "", bar: !!document.querySelector(".loading-bar"), samePage: window.samePage === 1, typed: [...document.querySelectorAll("main input")].some((i) => i.value === "Typed before the pause") })`;
let bad = 0;
const check = (ok, what) => {
  if (!ok && !old) bad++;
  console.log(ok ? "ok  " : "FAIL", what);
};

/** Watches for `ms`, printing every change; pictures: { "overlay": file, "note": file }. */
async function watch(ms, shots = {}) {
  const from = Date.now();
  const seen = [];
  let last = "";
  while (Date.now() - from < ms) {
    const s = await js(LOOK);
    if (s && JSON.stringify(s) !== last) {
      last = JSON.stringify(s);
      seen.push({ at: Date.now() - from, ...s });
      console.log(`  ${((Date.now() - from) / 1000).toFixed(1)} s`, last);
      for (const k of ["overlay", "note"]) if (s[k] && shots[k]) (await sleep(150), await shot(shots[k]), delete shots[k]);
    }
    await sleep(150);
  }
  return seen;
}
async function form() {
  await cdp("Page.navigate", { url: base + "/#/groups" });
  await cdp("Page.reload");
  await sleep(3500);
  await js(`(() => { window.samePage = 1; const i = [...document.querySelectorAll("main input")].find((x) => ["text", "search", ""].includes(x.type)); const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set; set.call(i, "Typed before the pause"); i.dispatchEvent(new Event("input", { bubbles: true })); })()`);
  await sleep(300);
}
// The console tells the server that somebody uses it: a request that needs no click on a button.
const use = () => js(`window.dispatchEvent(new Event("pointerdown")); true`);

try {
  console.log("1. text typed in a form, the API answers 6 s late");
  await form();
  signal("STOP");
  setTimeout(() => signal("CONT"), 6000);
  await sleep(3200);
  await use();
  let seen = await watch(8000, { overlay: "slow-overlay", note: "slow-note" });
  check(!seen.some((s) => s.overlay), "never says the server is down");
  check(seen.some((s) => s.note), "says that the server is busy");
  check(seen.at(-1).samePage && seen.at(-1).typed, "the page and the typed text are still there");
  check(!seen.at(-1).note && !seen.at(-1).bar, "the indicator is gone at the end");

  console.log("2. a page opened while the API answers 9 s late");
  signal("STOP");
  setTimeout(() => signal("CONT"), 9000);
  await js(`location.hash = "#/policies"; true`);
  seen = await watch(13000, { note: "load-note" });
  check(!seen.some((s) => s.overlay), "never says the server is down");
  check(seen.some((s) => s.bar), "shows the loading bar");
  check(!!(await js(`document.querySelector("main")?.innerText.length > 200`)), "the page has loaded in the end");
  await shot("load-done");

  console.log("3. the server is gone for 8 s");
  await form();
  podman("stop", "-t", "1", name);
  await use();
  setTimeout(() => podman("start", name), 8000);
  seen = await watch(30000, { overlay: "gone-overlay" });
  const down = seen.find((s) => s.overlay);
  check(down && down.at < 6000, `says that the server is down, after ${down ? (down.at / 1000).toFixed(1) : "-"} s`);
  check(!seen.at(-1).overlay && seen.at(-1).samePage && seen.at(-1).typed, "goes on by itself, with the typed text");
} finally {
  signal("CONT");
  await close();
}
process.exit(bad ? 1 : 0);
