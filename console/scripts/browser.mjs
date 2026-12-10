// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A headless browser on the console for the capture scripts (screenshots.mjs, tour.mjs): started with
// a throwaway profile, signed in with ADMIN, light theme, driven over the DevTools protocol.
// Environment: BROWSER, CONSOLE_URL, ADMIN, OUT, WIDTH, HEIGHT, SCALE, THEME, SIGNED_OUT. A WIDTH below
// 700 (a phone, e.g. WIDTH=390 HEIGHT=844) also emulates touch, at two image pixels per CSS pixel.
import { spawn } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";

/** Starts the browser; `cdp(method, params)` sends a DevTools command, `close()` ends it. */
export async function openConsole() {
  const browser = process.env.BROWSER;
  const base = process.env.CONSOLE_URL ?? "http://127.0.0.1:8080";
  const token = process.env.ADMIN;
  const out = process.env.OUT ?? "docs/images";
  const width = Number(process.env.WIDTH ?? 1280);
  const height = Number(process.env.HEIGHT ?? 860);
  const phone = width < 700;
  const scale = Number(process.env.SCALE ?? (phone ? 2 : 1));
  const signedOut = process.env.SIGNED_OUT === "1";
  if (!browser || (!token && !signedOut)) throw new Error("set BROWSER and ADMIN");
  mkdirSync(out, { recursive: true });

  const port = 9300 + Math.floor(Math.random() * 500);
  const profile = join(process.env.TEMP ?? "/tmp", "mydm-shots-" + port);
  const proc = spawn(browser, [
    "--headless=new",
    `--remote-debugging-port=${port}`,
    `--window-size=${width},${height}`,
    "--no-first-run",
    "--disable-extensions",
    `--user-data-dir=${profile}`,
    "about:blank",
  ]);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  let targets;
  for (let i = 0; i < 50 && !targets; i++) {
    await sleep(200);
    try {
      targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
    } catch {
      /* not up yet */
    }
  }
  const page = targets.find((t) => t.type === "page");
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let id = 0;
  const pending = new Map();
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  };
  const cdp = (method, params = {}) =>
    new Promise((resolve) => {
      const n = ++id;
      pending.set(n, resolve);
      ws.send(JSON.stringify({ id: n, method, params }));
    });

  await cdp("Page.enable");
  await cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: phone });
  if (phone) await cdp("Emulation.setTouchEmulationEnabled", { enabled: true });
  // The console fills an empty organization region from the browser's languages: a capture must not
  // decide that, so this browser names a language without a region (the console then shows English).
  await cdp("Page.addScriptToEvaluateOnNewDocument", {
    source: `Object.defineProperty(navigator, "languages", { get: () => ["eo"] }); Object.defineProperty(navigator, "language", { get: () => "eo" });`,
  });
  await cdp("Page.navigate", { url: base + "/" });
  await sleep(1500);
  if (!signedOut) {
    await cdp("Runtime.evaluate", { expression: `sessionStorage.setItem("mydm.token", ${JSON.stringify(token)}); true` });
  }
  // THEME=light|dark pins the console theme for the shots (default light, so the docs stay consistent).
  await cdp("Runtime.evaluate", { expression: `localStorage.setItem("mydm.theme", ${JSON.stringify(process.env.THEME ?? "light")}); true` });

  /** Closes the browser and removes its profile. */
  async function close() {
    // Edge on Windows starts itself again under another process, so killing the one started here would
    // leave the browser running: ask it to close, then remove its throwaway profile.
    await Promise.race([cdp("Browser.close"), sleep(5000)]);
    ws.close();
    proc.kill();
    await sleep(1000);
    try {
      rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
    } catch {
      console.warn("could not remove", profile);
    }
  }
  return { cdp, sleep, base, out, close };
}
