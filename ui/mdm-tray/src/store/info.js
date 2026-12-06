// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The information window as a page (Linux): tabs from /api/info (mdm_ui_core::info), drawn with
// textContent only. It can ask for a sync round and nothing else.
"use strict";
let info = null;
let current = new URLSearchParams(location.search).get("tab") || "status";

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function draw() {
  if (!info) return;
  const tabs = document.getElementById("tabs");
  tabs.replaceChildren();
  if (!info.tabs.some((t) => t.id === current)) current = info.tabs[0].id;
  for (const t of info.tabs) {
    const b = el("button", "", t.title);
    b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", String(t.id === current));
    b.addEventListener("click", () => { current = t.id; draw(); });
    tabs.append(b);
  }
  const tab = info.tabs.find((t) => t.id === current);
  const page = document.getElementById("page");
  page.replaceChildren();
  if (tab.headline) page.append(el("p", "headline" + (tab.tone ? " tone-" + tab.tone : ""), tab.headline));
  for (const s of tab.sections) {
    if (!s.rows.length) continue;
    const box = el("section", "section");
    if (s.title) box.append(el("h2", "", s.title));
    const dl = el("dl");
    for (const r of s.rows) {
      dl.append(el("dt", "", r.label));
      dl.append(el("dd", r.tone ? "tone-" + r.tone : "", r.value || ""));
    }
    box.append(dl);
    page.append(box);
  }
  if (tab.buttons && tab.buttons.length) {
    const bar = el("div", "buttons");
    for (const b of tab.buttons) {
      if (b.action === "sync_now") {
        const x = el("button", "primary", b.label);
        x.addEventListener("click", async () => {
          x.disabled = true;
          await fetch("/api/sync_now", { method: "POST", headers: { "X-MyDM-Store": "1" }, body: "{}" });
          setTimeout(load, 3000);
        });
        bar.append(x);
      } else if (b.action === "open" && b.link && b.link.startsWith("https://")) {
        const a = el("a", "", b.label);
        a.href = b.link;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        bar.append(a);
      }
    }
    page.append(bar);
  }
  document.title = tab.title + " · MyDM";
}

async function load() {
  try {
    const r = await fetch("/api/info");
    if (r.ok) { info = await r.json(); draw(); }
  } catch (_) { /* the tray went away: keep what is shown */ }
}

load();
setInterval(load, 15000);
