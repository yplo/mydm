// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The information window as a page (Linux): tabs from /api/info (mdm_ui_core::info), drawn with
// textContent only. It can ask for a sync round and switch parts of settings sync on or off
// (within the policy; the tray runs `mydm-sync choose`), and nothing else.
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
      const dt = el("dt");
      if (r.switch) {
        const label = el("label", "switch");
        const box = el("input");
        box.type = "checkbox";
        box.setAttribute("role", "switch");
        box.checked = r.switch.on;
        box.addEventListener("change", async () => {
          box.disabled = true;
          const here = document.getElementById("here");
          await fetch("/api/choose", {
            method: "POST",
            headers: { "X-MyDM-Store": "1" },
            body: JSON.stringify({ part: r.switch.part, on: box.checked, here: !!(here && here.checked) }),
          });
          setTimeout(load, 1500);
        });
        label.append(box, document.createTextNode(" " + r.label));
        dt.append(label);
      } else {
        dt.textContent = r.label;
      }
      dl.append(dt);
      dl.append(el("dd", r.tone ? "tone-" + r.tone : "", r.value || ""));
    }
    box.append(dl);
    page.append(box);
  }
  if (tab.choice_scope) {
    const label = el("label", "scope");
    const box = el("input");
    box.type = "checkbox";
    box.id = "here";
    label.append(box, document.createTextNode(" " + tab.choice_scope));
    page.append(label);
  }
  if (tab.buttons && tab.buttons.length) {
    const bar = el("div", "buttons");
    for (const b of tab.buttons) {
      if (b.action === "sync_now") {
        syncButton = el("button", "primary", b.label);
        syncButton.dataset.label = b.label;
        syncButton.addEventListener("click", sync);
        syncSaid = el("span", "said");
        // Read out when it changes, not when the page is drawn again.
        syncSaid.setAttribute("role", "status");
        bar.append(syncButton, syncSaid);
        said(look);
      } else if (b.action === "open_store") {
        // The store is this server's own first page.
        const a = el("a", "", b.label);
        a.href = "/";
        a.target = "_blank";
        a.rel = "noopener";
        bar.append(a);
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

// **Refresh** and **Sync now**: asks for a check for changes and follows it (mdm_ui_core::refresh).
// `show` gets each change, the last one with the result.
async function follow(show) {
  let look = null;
  try {
    let r = await fetch("/api/check", { method: "POST", headers: { "X-MyDM-Store": "1" }, body: "{}" });
    for (;;) {
      if (!r.ok) return null;
      look = await r.json();
      show(look);
      if (look.state !== "busy") return look;
      await new Promise((f) => setTimeout(f, 500));
      r = await fetch("/api/check");
    }
  } catch (_) {
    return null; // the tray went away
  }
}

let syncButton = null, syncSaid = null, look = null, hide = 0;

// How the check stands, beside the button. The page may have been drawn again meanwhile.
function said(l) {
  look = l;
  if (!syncButton) return;
  const busy = l !== null && l.state === "busy";
  syncButton.disabled = busy;
  syncButton.textContent = (l && l.button) || syncButton.dataset.label;
  syncButton.classList.toggle("spins", busy);
  syncSaid.classList.toggle("bad", l !== null && (l.state === "failed" || l.state === "refused"));
  syncSaid.textContent = l === null ? "" : l.text;
}

async function sync() {
  clearTimeout(hide);
  const end = await follow(said);
  if (end === null) said(null);
  else if (end.state === "done") hide = setTimeout(() => said(null), 10000);
  load();
}

async function load() {
  try {
    const r = await fetch("/api/info");
    if (r.ok) { info = await r.json(); draw(); }
  } catch (_) { /* the tray went away: keep what is shown */ }
}

load();
setInterval(load, 15000);
