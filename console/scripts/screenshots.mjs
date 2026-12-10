// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Capture console screenshots for docs/ with a headless Chromium-family browser over the DevTools
// protocol (no extra packages). Signs in by putting the admin token in sessionStorage, the same place
// the sign-in form puts it; the token never appears in a screenshot.
//
//   THEME=dark BROWSER="C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" \
//   CONSOLE_URL=http://127.0.0.1:8080 ADMIN=<token> OUT=docs/images node console/scripts/screenshots.mjs page=route ...
//
// Each argument is name=route, e.g. console-devices=devices console-device=device/<id>. CLICK=name:Button
// clicks buttons first; TYPE=name:<input aria-label>|text then types into an input. SIGNED_OUT=1
// shoots the sign-in page instead (no token needed). SUBMIT_WAIT=<ms> waits longer for a submitted search.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { openConsole } from "./browser.mjs";

const { cdp, sleep, base, out, close } = await openConsole();

for (const arg of process.argv.slice(2)) {
  const [name, route] = arg.split("=");
  await cdp("Page.navigate", { url: `${base}/#/${route}` });
  // Let the fragment navigation commit first, or the reload can land on the old address.
  await sleep(500);
  await cdp("Page.reload", { ignoreCache: true });
  await sleep(2500);
  if (process.env.CLICK) {
    // Optional: click the first button (else list item, link or table row) with this text before the shot (e.g. "Generate QR"); several
    // clicks in turn separated by "|" (e.g. "console-admx-templates:Windows Components|Camera").
    const [rname, texts] = process.env.CLICK.split(":");
    if (rname === name) {
      for (const text of texts.split("|")) {
        await cdp("Runtime.evaluate", {
          expression: `(() => { const has = (e) => e.textContent.includes(${JSON.stringify(text)}) || e.ariaLabel === ${JSON.stringify(text)}; ([...document.querySelectorAll("button")].find(has) ?? [...document.querySelectorAll("li, a, tr.click")].find(has))?.click(); return true; })()`,
        });
        await sleep(1500);
      }
    }
  }
  if (process.env.SELECT) {
    // Optional: pick an option in the first <select> that has it, by its value, after any clicks
    // (e.g. "console-package-browser-feed-rpm-preset:epel-9" picks the EPEL 9 preset), and scroll it to the top.
    const [rname, value] = process.env.SELECT.split(/:(.*)/s);
    if (rname === name) {
      await cdp("Runtime.evaluate", {
        expression: `(() => { const s = [...document.querySelectorAll("select")].find(x => [...x.options].some(o => o.value === ${JSON.stringify(value)})); if (!s) return false; const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set; set.call(s, ${JSON.stringify(value)}); s.dispatchEvent(new Event("change", { bubbles: true })); s.scrollIntoView({ block: "start" }); return true; })()`,
      });
      await sleep(1500);
    }
  }
  if (process.env.TYPE) {
    // Optional: type into the input whose aria-label contains the given text, after any clicks
    // (e.g. "web-package-suggest:App name or package ID|zip"), so a suggestion popup shows.
    const [rname, rest] = process.env.TYPE.split(/:(.*)/s);
    if (rname === name) {
      const [label, text] = rest.split("|");
      await cdp("Runtime.evaluate", {
        expression: `(() => { const i = [...document.querySelectorAll("input")].find(x => (x.getAttribute("aria-label") ?? "").includes(${JSON.stringify(label)})); if (!i) return false; i.focus(); const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set; set.call(i, ${JSON.stringify(text)}); i.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`,
      });
      await sleep(2000);
      if (process.env.SUBMIT === name) {
        // Optional: submit the typed text (the input's form, as Enter does) and close any popup.
        await cdp("Runtime.evaluate", {
          expression: `(() => { document.activeElement?.form?.requestSubmit(); return true; })()`,
        });
        await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
        await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
        await cdp("Runtime.evaluate", { expression: `document.activeElement?.blur(); true` });
        await sleep(Number(process.env.SUBMIT_WAIT ?? 2500));
      }
    }
  }
  if (process.env.SCROLL) {
    // Optional: scroll the first heading containing this text to the top (e.g. a section far down
    // the Settings page: "web-sizing:Memory, disk and network"); several shots as
    // "a:First heading;b:Second heading".
    const text = process.env.SCROLL.split(";").map((e) => e.split(/:(.*)/s)).find(([n]) => n === name)?.[1];
    if (text !== undefined) {
      await cdp("Runtime.evaluate", {
        expression: `[...document.querySelectorAll("h1,h2,h3,legend")].find(h => h.textContent.includes(${JSON.stringify(text)}))?.scrollIntoView({ block: "start" }); true`,
      });
      await sleep(800);
    }
  }
  const shot = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  writeFileSync(join(out, `${name}.png`), Buffer.from(shot.result.data, "base64"));
  console.log("saved", name);
}
await close();
