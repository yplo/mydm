// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// MyDM App Store (web version): served by the tray on a loopback port (ui/mdm-tray/src/store.rs).
// Every call goes to that server, which turns it into one request to the agent.
"use strict";

const PAGE = 48;
const $ = (id) => document.getElementById(id);
let S = {};
const t = (k, vars) => {
  let s = S[k] || k;
  for (const [n, v] of Object.entries(vars || {})) s = s.split("{" + n + "}").join(String(v));
  return s;
};
const view = { query: "", category: null, filter: "all", offset: 0, unapproved: false };
let timer = null;
let lastStore = null;
/** The icon set the agent picked for this device (`store.icon_set`; older agents send none). */
let iconSet = "";

/** One of MyDM's bundled icons: `{kind}` or `{category, name}` (served by the tray, never the agent). */
function glyph(q, cls) {
  const img = el("img", cls);
  img.alt = "";
  img.loading = "lazy";
  const p = new URLSearchParams(q);
  if (iconSet) p.set("set", iconSet);
  img.src = "/api/glyph?" + p.toString();
  return img;
}

/** A button with an icon before its words. */
function iconButton(cls, label, kind) {
  const b = el("button", cls);
  if (iconSet) b.appendChild(glyph({ kind }, "glyph"));
  b.append(label);
  return b;
}

async function api(op, body) {
  const r = await fetch("/api/" + op, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-MyDM-Store": "1" },
    body: JSON.stringify(body || {}),
    credentials: "same-origin",
  });
  if (!r.ok) throw new Error(String(r.status));
  return r.json();
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}

function banner(text, bad) {
  const b = $("banner");
  b.hidden = !text;
  b.textContent = text || "";
  b.classList.toggle("bad", !!bad);
}

function iconFor(app) {
  if (app.has_icon) {
    const img = el("img", "icon");
    img.alt = "";
    img.loading = "lazy";
    img.src = "/api/icon?id=" + encodeURIComponent(app.id);
    img.onerror = () => img.replaceWith(letter(app.name));
    return img;
  }
  return iconSet ? glyph({ category: app.category || "", name: app.name || "" }, "icon") : letter(app.name);
}

function letter(name) {
  const d = el("div", "icon", (name || "?").trim().charAt(0).toUpperCase());
  d.setAttribute("aria-hidden", "true");
  return d;
}

function stateLine(a) {
  switch (a.state) {
    case "installed":
      return [t(a.required ? "Installed by your organization" : "Installed") + (a.installed_version ? " · " + a.installed_version : ""), "ok"];
    case "update_available":
      return [t("Installed {installed}, offered {version}", { installed: a.installed_version || "?", version: a.version || "?" }), "warn"];
    case "installing":
      return [t("Installing…"), ""];
    case "failed":
      return [t("Failed: {reason}", { reason: a.detail || "?" }), "bad"];
    default:
      if (a.required) return [t("Waiting to be installed"), ""];
      return [a.version ? t("Version {version}", { version: a.version }) : t("Not installed"), ""];
  }
}

function appCard(a) {
  const li = el("li", "app");
  li.appendChild(iconFor(a));
  const info = el("div", "info");
  info.appendChild(el("p", "name", a.name));
  const meta = [a.publisher, a.kind === "driver" ? t("Driver update") : a.kind === "firmware" ? t("Firmware update") : null].filter(Boolean).join(" · ");
  if (meta || a.category) {
    const m = el("p", "meta", meta);
    if (a.category) {
      if (meta) m.append(" ");
      m.appendChild(el("span", "chip", a.category));
    }
    info.appendChild(m);
  }
  if (a.description) info.appendChild(el("p", "desc", a.description));
  const [line, tone] = stateLine(a);
  info.appendChild(el("div", "state " + tone, line));
  if (a.state === "installing") {
    const bar = el("div", "bar");
    const fill = el("span");
    const p = a.progress;
    if (p && p.total_bytes && p.phase === "downloading") {
      fill.style.width = Math.min(100, Math.round((100 * p.done_bytes) / p.total_bytes)) + "%";
    } else {
      bar.classList.add("busy");
    }
    bar.appendChild(fill);
    info.appendChild(bar);
  }
  li.appendChild(info);
  const act = el("div", "act");
  let label = null;
  // The organization installs required apps by itself: nothing to press.
  if (a.required) label = null;
  else if (a.state === "available") label = t("Install");
  else if (a.state === "update_available") label = t("Update");
  else if (a.state === "failed") label = t("Try again");
  if (label) {
    const b = iconButton("primary", label, a.state === "available" ? "install" : "update");
    b.onclick = async () => {
      b.disabled = true;
      try {
        const r = await api("install", { id: a.id });
        if (r.error) banner(t("Failed: {reason}", { reason: r.error.message }), true);
      } catch (e) {
        banner(t("The store can't reach the MyDM agent."), true);
      }
      load();
    };
    act.appendChild(b);
  } else if (a.state === "installing" && !a.required) {
    const b = el("button", "primary", t("Installing…"));
    b.disabled = true;
    act.appendChild(b);
  }
  li.appendChild(act);
  return li;
}

function catalogCard(c) {
  const li = el("li", "app");
  li.appendChild(iconSet ? glyph({ category: c.category || "", name: c.name || "" }, "icon") : letter(c.name));
  const info = el("div", "info");
  info.appendChild(el("p", "name", c.name));
  const meta = [c.publisher, c.version, c.source ? t("From {source}", { source: c.source }) : null].filter(Boolean).join(" · ");
  if (meta) info.appendChild(el("p", "meta", meta));
  if (c.description) info.appendChild(el("p", "desc", c.description));
  const r = c.request;
  if (r) {
    const words = { pending: [t("Requested"), "warn"], approved: [t("Approved, being prepared"), "ok"], denied: [t("Denied"), "bad"] }[r.state] || [r.state, ""];
    info.appendChild(el("div", "state " + words[1], words[0]));
    if (r.note) info.appendChild(el("div", "state", t("Note from IT: {note}", { note: r.note })));
  }
  li.appendChild(info);
  const act = el("div", "act");
  if (!r || r.state === "denied") {
    const b = iconButton("ghost", t("Request"), "request");
    b.onclick = () => ask(c);
    act.appendChild(b);
  }
  li.appendChild(act);
  return li;
}

function ask(c) {
  const d = $("ask");
  $("ask-title").textContent = t("Request {name}", { name: c.name });
  $("reason").value = "";
  $("ask-error").hidden = true;
  d.onclose = async () => {
    if (d.returnValue !== "send") return;
    try {
      const r = await api("request", { feed_id: c.feed_id, package_id: c.package_id, reason: $("reason").value });
      if (r.error) banner(t("Couldn't send: {reason}", { reason: r.error.message }), true);
      else banner(t("Request sent. IT will look at it."));
    } catch (e) {
      banner(t("The store can't reach the MyDM agent."), true);
    }
    load();
  };
  d.showModal();
}

function navItem(label, count, current, onClick) {
  const li = el("li");
  const b = el("button");
  b.appendChild(el("span", "", label));
  if (count !== null && count !== undefined) b.appendChild(el("span", "count", String(count)));
  b.setAttribute("aria-current", current ? "true" : "false");
  b.onclick = onClick;
  li.appendChild(b);
  return li;
}

function drawSide(p) {
  const f = $("filters");
  f.replaceChildren();
  const c = p ? p.counts : {};
  for (const [key, label] of [["all", "All"], ["installed", "Installed"], ["available", "Available"], ["updates", "Updates"]]) {
    f.appendChild(navItem(t(label), c[key], !view.unapproved && view.filter === key, () => {
      view.unapproved = false;
      $("unapproved").checked = false;
      view.filter = key;
      view.offset = 0;
      load();
    }));
  }
  const cats = $("cats");
  cats.replaceChildren();
  const list = (p && p.categories) || [];
  $("cat-head").hidden = list.length === 0;
  if (list.length) {
    cats.appendChild(navItem(t("All categories"), null, !view.category, () => { view.category = null; view.offset = 0; load(); }));
    for (const cat of list) {
      cats.appendChild(navItem(cat.name, cat.count, view.category && view.category.toLowerCase() === cat.name.toLowerCase(), () => {
        view.category = cat.name;
        view.offset = 0;
        load();
      }));
    }
  }
  $("unapproved-box").hidden = !(p && p.unapproved_allowed);
}

function pager(total) {
  $("pager").hidden = total <= PAGE;
  const from = total ? view.offset + 1 : 0;
  const to = Math.min(view.offset + PAGE, total);
  $("range").textContent = t("{from}–{to} of {total}", { from, to, total });
  $("prev").disabled = view.offset === 0;
  $("next").disabled = to >= total;
}

async function load() {
  clearTimeout(timer);
  let p;
  try {
    p = await api("list", { query: view.query, category: view.category, filter: view.filter, offset: view.unapproved ? 0 : view.offset, limit: view.unapproved ? 1 : PAGE });
  } catch (e) {
    banner(t("The store can't reach the MyDM agent."), true);
    return;
  }
  if (p.error) {
    banner(p.error.code === "unavailable" && /turned off/.test(p.error.message) ? t("The app store is turned off on this device.") : p.error.message, true);
    drawSide(null);
    return;
  }
  lastStore = p.store;
  iconSet = (p.store && p.store.icon_set) || "";
  drawSide(p.store);
  const apps = $("apps");
  const empty = $("empty");
  if (view.unapproved) {
    $("section").hidden = false;
    $("section").textContent = t("Unapproved apps");
    $("section-note").hidden = false;
    $("section-note").textContent = t("These apps aren't approved for this device. You can ask IT for one.");
    let c;
    try {
      c = await api("catalog", { query: view.query, offset: view.offset, limit: PAGE });
    } catch (e) {
      c = { error: { message: "?" } };
    }
    if (c.error) {
      apps.replaceChildren();
      empty.hidden = false;
      empty.textContent = t("Unapproved apps can't be listed right now: {reason}", { reason: c.error.message });
      $("pager").hidden = true;
      return;
    }
    const items = c.catalog.items || [];
    apps.replaceChildren(...items.map(catalogCard));
    empty.hidden = items.length > 0;
    empty.textContent = t("No apps match.");
    pager(c.catalog.total);
    return;
  }
  $("section").hidden = true;
  $("section-note").hidden = true;
  const s = p.store;
  apps.replaceChildren(...s.apps.map(appCard));
  empty.hidden = s.apps.length > 0;
  empty.textContent = s.counts.all === 0 && !view.query && !view.category ? t("Your organization hasn't offered any apps yet.") : t("No apps match.");
  pager(s.total);
  // Installs in progress: look again shortly so the bars move.
  if (s.apps.some((a) => a.state === "installing")) timer = setTimeout(load, 2000);
}

async function start() {
  try {
    S = await (await fetch("/api/strings", { credentials: "same-origin" })).json();
  } catch (e) {
    S = {};
  }
  for (const e of document.querySelectorAll("[data-t]")) e.textContent = t(e.dataset.t);
  for (const e of document.querySelectorAll("[data-ph]")) {
    e.placeholder = t(e.dataset.ph);
    e.setAttribute("aria-label", t(e.dataset.ph));
  }
  document.title = t("App Store") + " · MyDM";
  // About MyDM (NOTICE: legal notices name MyDM with its link); facts from the tray.
  $("about-version").textContent = t("Version {version}", { version: S["about.version"] || "" });
  $("about-copyright").textContent = S["about.copyright"] || "© MyDM contributors";
  $("about-license").textContent = t("License: {license}", { license: S["about.license"] || "LGPL-3.0-only" });
  $("about-link").href = S["about.url"] || "https://github.com/yplo/mydm";
  let typing = null;
  // Unapproved apps are searched on the server: a letter or two may be a slip, so it waits longer.
  const pause = () => (view.unapproved && /^[\x20-\x7e]{1,2}$/.test($("search").value.trim()) ? 1000 : 250);
  $("search").addEventListener("input", () => {
    clearTimeout(typing);
    typing = setTimeout(() => {
      view.query = $("search").value.trim();
      view.offset = 0;
      load();
    }, pause());
  });
  $("unapproved").addEventListener("change", () => {
    view.unapproved = $("unapproved").checked;
    view.offset = 0;
    banner(null);
    load();
  });
  $("prev").onclick = () => { view.offset = Math.max(0, view.offset - PAGE); load(); main.scrollTo(0, 0); };
  $("next").onclick = () => { view.offset += PAGE; load(); document.querySelector("main").scrollTo(0, 0); };
  $("refresh").onclick = () => { banner(null); load(); };
  // Lab screenshots and links: ?q=, ?filter=, ?unapproved=1
  const u = new URLSearchParams(location.search);
  if (u.get("q")) { view.query = u.get("q"); $("search").value = view.query; }
  if (u.get("filter")) view.filter = u.get("filter");
  if (u.get("unapproved") === "1") { view.unapproved = true; $("unapproved").checked = true; }
  load();
  $("search").focus();
}

const main = document.querySelector("main");
start();
