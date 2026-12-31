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
const view = { query: "", category: null, filter: "all", offset: 0, unapproved: false, history: false };
let timer = null;
let lastStore = null;
/** The app whose details are open: its key and the function that draws it. */
let open = null;
/** The category of the apps without one; no real category can have this name. */
const NO_CATEGORY = "\u0001";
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

let hideSaid = 0;

function said(l) {
  const p = $("said"), b = $("refresh");
  const busy = l !== null && l.state === "busy";
  b.disabled = busy;
  b.textContent = (l && l.button) || t("Refresh");
  b.classList.toggle("spins", busy);
  p.classList.toggle("bad", l !== null && (l.state === "failed" || l.state === "refused"));
  p.textContent = l === null ? "" : l.text;
}

// Refresh: the list comes again once the agent has read the policy, or whatever else came of it.
async function check() {
  banner(null);
  clearTimeout(hideSaid);
  const end = await follow(said);
  if (end === null) said(null);
  else if (end.state === "done") hideSaid = setTimeout(() => said(null), 10000);
  load();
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

/** The icon that comes with the list, else the picture for the app's kind. */
function catalogIcon(c) {
  if (c.icon && c.icon.media_type === "image/png") {
    const img = el("img", "icon");
    img.alt = "";
    img.src = "data:image/png;base64," + c.icon.data;
    img.onerror = () => img.replaceWith(letter(c.name));
    return img;
  }
  if (!iconSet) return letter(c.name);
  return glyph(c.icon_kind ? { kind: c.icon_kind } : { category: "", name: c.name || "" }, "icon");
}

function letter(name) {
  const d = el("div", "icon", (name || "?").trim().charAt(0).toUpperCase());
  d.setAttribute("aria-hidden", "true");
  return d;
}

// Why it didn't install: the common reasons in the user's language (an older agent doesn't name
// them), then what the installer printed.
function failure(x) {
  if (!x.reason) return x.detail || "?";
  const said = t(x.reason.text, x.reason.values || {});
  return x.reason.more ? said + ": " + x.reason.more : said;
}

function stateLine(a) {
  if (a.restart) return [t(a.restart === "finish" ? "Restart to finish" : "Restart to continue"), "warn"];
  switch (a.state) {
    case "installed":
      if (a.kind === "windows_update") return [t("Installed"), "ok"];
      return [t(a.required ? "Installed by your organization" : "Installed") + (a.installed_version ? " · " + a.installed_version : ""), "ok"];
    case "update_available":
      return [t("Installed {installed}, offered {version}", { installed: a.installed_version || "?", version: a.version || "?" }), "warn"];
    case "installing":
      return [a.step.line, ""];
    case "failed":
      return [t("Failed: {reason}", { reason: failure(a) }) + (a.retry_waits ? " · " + t("Waiting to try again") : ""), "bad"];
    default:
      if (a.required) return [t("Waiting to be installed"), ""];
      return [a.version ? t("Version {version}", { version: a.version }) : t("Not installed"), ""];
  }
}

/** What a driver, firmware or Windows update is called; nothing for apps. */
function kindLabel(kind) {
  return { driver: t("Driver update"), firmware: t("Firmware update"), windows_update: t("Windows update") }[kind] || null;
}

/** A category as shown: MyDM's own one is translated, an admin's isn't. */
function categoryLabel(name) {
  if (name === NO_CATEGORY) return t("No category");
  return name === "Windows updates" ? t("Windows updates") : name;
}

/** An app's name, which opens its details; a click anywhere else on the card does too. */
function opens(li, x, key, draw) {
  const name = el("p", "name");
  const b = el("button", "open", x.name);
  b.setAttribute("aria-haspopup", "dialog");
  name.appendChild(b);
  li.addEventListener("click", (e) => {
    if (e.target.closest("button") && e.target !== b) return;
    // Not after marking text.
    if (e.target !== b && String(getSelection())) return;
    showDetails(x, key, draw);
  });
  return name;
}

function showDetails(x, key, draw) {
  const d = $("details");
  open = { key, draw };
  drawDetails(x);
  d.onclose = () => { open = null; };
  d.showModal();
  d.scrollTo(0, 0);
}

/** `draw` gives the parts: the icon, the lines under the name, the state, the button and the facts. */
function drawDetails(x) {
  const p = open.draw(x);
  $("details-standing").replaceChildren(...p.standing);
  $("details-act").replaceChildren(...(p.action ? [p.action] : []));
  // The text keeps its place and what is marked in it while an installation goes on.
  const now = JSON.stringify([x.name, x.description, x.website, p.meta, p.facts]);
  if (open.now === now) return;
  open.now = now;
  $("details-icon").replaceChildren(p.icon);
  $("details-name").textContent = x.name;
  $("details-meta").textContent = p.meta;
  $("details-meta").hidden = !p.meta;
  $("details-text").textContent = x.description || "";
  $("details-text").hidden = !x.description;
  const facts = [];
  for (const [label, value] of p.facts) if (value) facts.push(el("dt", "", t(label)), el("dd", "", value));
  if (/^https:\/\//.test(x.website || "")) {
    const a = el("a", "", x.website);
    a.href = x.website;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    const dd = el("dd");
    dd.appendChild(a);
    facts.push(el("dt", "", t("Website")), dd);
  }
  $("details-facts").replaceChildren(...facts);
}

/** How an app stands: its state in words, and a bar while it installs. */
function standing(a) {
  const [line, tone] = stateLine(a);
  const out = [el("div", "state " + tone, line)];
  if (a.state === "installing" && !a.restart) {
    const bar = el("div", "bar");
    const fill = el("span");
    if (a.step.percent !== null) {
      fill.style.width = a.step.percent + "%";
    } else {
      bar.classList.add("busy");
    }
    bar.appendChild(fill);
    out.push(bar);
  }
  return out;
}

function appParts(a) {
  return {
    icon: iconFor(a),
    meta: [a.publisher, kindLabel(a.kind)].filter(Boolean).join(" · "),
    standing: standing(a),
    action: appAction(a),
    facts: [["Publisher", a.publisher], ["Category", categoryLabel(a.category)], ["Version", a.version || a.installed_version]],
  };
}

function appCard(a) {
  const li = el("li", "app");
  li.appendChild(iconFor(a));
  const info = el("div", "info");
  info.appendChild(opens(li, a, a.id, appParts));
  const update = a.kind === "windows_update";
  const meta = [a.publisher, kindLabel(a.kind), update ? a.version : null].filter(Boolean).join(" · ");
  if (meta || a.category) {
    const m = el("p", "meta", meta);
    if (a.category && !update) {
      if (meta) m.append(" ");
      m.appendChild(el("span", "chip", a.category));
    }
    info.appendChild(m);
  }
  if (a.description) info.appendChild(el("p", "desc", a.description));
  info.append(...standing(a));
  li.appendChild(info);
  const act = el("div", "act");
  const b = appAction(a);
  if (b) act.appendChild(b);
  li.appendChild(act);
  return li;
}

/** The button of an app, or nothing. */
function appAction(a) {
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
    return b;
  }
  if (a.restart) {
    const b = iconButton("primary", t("Restart now"), "update");
    b.onclick = restart;
    return b;
  }
  if (a.state === "installing" && !a.required) {
    const b = el("button", "primary", a.step.button);
    b.disabled = true;
    return b;
  }
  return null;
}

/**
 * **Install all updates (n)** at the top of All apps and Updates, only while the agent counts
 * updates that wait for the person (`store.policy_updates`; older agents send none: no button).
 * No question first: each of them could be asked for with one press already.
 */
let askingAll = false;

function drawUpdateAll(s) {
  const box = $("update-all-box");
  const n = s && typeof s.policy_updates === "number" ? s.policy_updates : 0;
  const here = !view.unapproved && !view.history && !view.category && (view.filter === "all" || view.filter === "updates");
  box.hidden = !(here && n >= 1);
  if (box.hidden) return;
  const label = t("Install all updates ({n})", { n });
  const b = iconButton("primary", label, "update");
  b.id = "update-all";
  b.onclick = async () => {
    b.disabled = true;
    askingAll = true;
    banner(null);
    try {
      const r = await api("install_updates", {});
      if (r.error) banner(t("Failed: {reason}", { reason: r.error.message }), true);
    } catch (e) {
      banner(t("The store can't reach the MyDM agent."), true);
    }
    askingAll = false;
    load();
  };
  // Not drawn anew while it waits for its answer, nor when nothing changed (keeps the keyboard).
  const old = $("update-all");
  if (askingAll || (old && !old.disabled && old.textContent === label)) return;
  box.replaceChildren(b);
}

// The person says yes first, and once more when somebody else is signed in too.
async function restart() {
  const head = t("Restart the computer now?") + "\n\n";
  if (!confirm(head + t("Save your work first. The installation goes on after the restart."))) return;
  try {
    let r = await api("restart", {});
    if (r.error && r.error.code === "others") {
      if (!confirm(head + t("Somebody else is signed in too and would lose unsaved work. Restart anyway?"))) return;
      r = await api("restart", { others_ok: true });
    }
    if (r.error) banner(t("Failed: {reason}", { reason: r.error.message }), true);
    else banner(t("Restarting…"));
  } catch (e) {
    banner(t("The store can't reach the MyDM agent."), true);
  }
}

/** Where a request for an unapproved app stands, and IT's answer. */
function requestLines(c) {
  const r = c.request;
  if (!r) return [];
  const words = { pending: [t("Requested"), "warn"], approved: [t("Approved, being prepared"), "ok"], denied: [t("Denied"), "bad"] }[r.state] || [r.state, ""];
  const out = [el("div", "state " + words[1], words[0])];
  if (r.note) out.push(el("div", "state", t("Note from IT: {note}", { note: r.note })));
  return out;
}

function requestButton(c) {
  if (c.request && c.request.state !== "denied") return null;
  const b = iconButton("ghost", t("Request"), "request");
  b.onclick = () => {
    $("details").close();
    ask(c);
  };
  return b;
}

function catalogMeta(c) {
  return [c.publisher, c.version, c.source ? t("From {source}", { source: c.source }) : null].filter(Boolean).join(" · ");
}

const catalogKey = (c) => c.feed_id + "/" + c.package_id;

function catalogParts(c) {
  return {
    icon: catalogIcon(c),
    meta: catalogMeta(c),
    standing: requestLines(c),
    action: requestButton(c),
    facts: [["Publisher", c.publisher], ["Version", c.version], ["Source", c.source]],
  };
}

function catalogCard(c) {
  const li = el("li", "app");
  li.appendChild(catalogIcon(c));
  const info = el("div", "info");
  info.appendChild(opens(li, c, catalogKey(c), catalogParts));
  const meta = catalogMeta(c);
  if (meta) info.appendChild(el("p", "meta", meta));
  if (c.description) info.appendChild(el("p", "desc", c.description));
  info.append(...requestLines(c));
  li.appendChild(info);
  const act = el("div", "act");
  const b = requestButton(c);
  if (b) act.appendChild(b);
  li.appendChild(act);
  return li;
}

/** The day of a time, and how it is called: today, yesterday or its date. */
function dayOf(d) {
  const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate());
  const ago = Math.round((day(new Date()) - day(d)) / 86400000);
  const lang = document.documentElement.lang || undefined;
  if (ago === 0) return t("Today");
  if (ago === 1) return t("Yesterday");
  return d.toLocaleDateString(lang, { weekday: "long", year: "numeric", month: "long", day: "numeric" });
}

/** One change of the history: the app, what happened to it, and when. */
function historyRow(e) {
  const li = el("li", "change");
  const img = el("img", "icon");
  img.alt = "";
  img.loading = "lazy";
  img.src = "/api/icon?id=" + encodeURIComponent(e.id);
  img.onerror = () => img.replaceWith(letter(e.name));
  li.appendChild(img);
  const info = el("div", "info");
  info.appendChild(el("p", "name", e.name));
  const v = e.version || "";
  const [words, tone] = {
    installed: [t("Installed"), "ok"],
    updated: [t("Updated"), "ok"],
    removed: [t("Removed"), ""],
    failed: [t("Failed: {reason}", { reason: failure(e) }), "bad"],
  }[e.action] || ["", ""];
  const versions = e.action === "updated" && e.from_version && v ? e.from_version + " → " + v : v;
  info.appendChild(el("div", "state " + tone, [words, versions].filter(Boolean).join(" · ")));
  li.appendChild(info);
  const when = el("div", "when");
  const at = new Date(e.at);
  const time = el("time", "", at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
  time.dateTime = e.at;
  when.appendChild(time);
  const tag = [
    kindLabel(e.kind),
    e.required ? t("Managed by your organization") : null,
  ].filter(Boolean).join(" · ");
  if (tag) when.appendChild(el("span", "", tag));
  li.appendChild(when);
  return li;
}

/** What was installed, updated and removed in the last year, newest first, under its day. */
async function loadHistory() {
  const apps = $("apps");
  const empty = $("empty");
  $("section").hidden = false;
  $("section").textContent = t("History");
  $("section-note").hidden = false;
  $("section-note").textContent = t("What was installed, updated and removed on this device in the last year.");
  let r;
  try {
    r = await api("history", { query: view.query, offset: view.offset, limit: PAGE });
  } catch (e) {
    r = { error: { message: t("The store can't reach the MyDM agent.") } };
  }
  if (!view.history) return;
  apps.classList.add("changes");
  if (r.error) {
    apps.replaceChildren();
    empty.hidden = true;
    $("pager").hidden = true;
    banner(r.error.message, true);
    return;
  }
  const items = r.history.items || [];
  const rows = [];
  let last = null;
  for (const e of items) {
    const day = dayOf(new Date(e.at));
    if (day !== last) rows.push(el("li", "day", day));
    last = day;
    rows.push(historyRow(e));
  }
  apps.replaceChildren(...rows);
  empty.hidden = items.length > 0;
  empty.textContent = view.query ? t("No apps match.") : t("Nothing was installed, updated or removed yet.");
  pager(r.history.total);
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
    f.appendChild(navItem(t(label), c[key], !view.unapproved && !view.history && view.filter === key, () => {
      view.unapproved = false;
      view.history = false;
      $("unapproved").checked = false;
      view.filter = key;
      view.offset = 0;
      load();
    }));
  }
  f.appendChild(navItem(t("History"), null, view.history, () => {
    view.unapproved = false;
    $("unapproved").checked = false;
    view.history = true;
    view.offset = 0;
    banner(null);
    load();
  }));
  const cats = $("cats");
  cats.replaceChildren();
  const list = [...((p && p.categories) || [])];
  // Last: the apps without a category, so that the numbers add up.
  if (p && p.uncategorized !== undefined) list.push({ name: NO_CATEGORY, count: p.uncategorized });
  $("cat-head").hidden = list.length === 0;
  if (list.length) {
    cats.appendChild(navItem(t("All categories"), null, !view.category && !view.history, () => { view.category = null; view.history = false; view.offset = 0; load(); }));
    for (const cat of list) {
      cats.appendChild(navItem(categoryLabel(cat.name), cat.count, !view.history && view.category && view.category.toLowerCase() === cat.name.toLowerCase(), () => {
        view.category = cat.name;
        view.history = false;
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

// What the list was drawn from: a look by itself (`quiet`) draws again only when it changed.
let seen = "";

async function load(quiet = false) {
  clearTimeout(timer);
  let p;
  try {
    p = await api("list", { query: view.query, category: view.category, filter: view.filter, offset: view.unapproved || view.history ? 0 : view.offset, limit: view.unapproved || view.history ? 1 : PAGE });
  } catch (e) {
    banner(t("The store can't reach the MyDM agent."), true);
    return;
  }
  // The agent may just be starting again: what is shown stays.
  if (p.error && quiet && p.error.code === "unreachable") {
    timer = setTimeout(() => load(true), 5000);
    return;
  }
  if (p.error) {
    banner(p.error.code === "unavailable" && /turned off/.test(p.error.message) ? t("The app store is turned off on this device.") : p.error.message, true);
    drawSide(null);
    drawUpdateAll(null);
    return;
  }
  // Shortly while something installs, so the bars move, else now and then: an install can also
  // start elsewhere (a required app, the tray).
  const again = () => {
    const busy = p.store.apps.some((a) => a.state === "installing" && !a.restart);
    timer = setTimeout(() => load(true), busy ? 1000 : 5000);
  };
  const now = JSON.stringify(p.store);
  if (quiet && now === seen) return again();
  seen = now;
  lastStore = p.store;
  iconSet = (p.store && p.store.icon_set) || "";
  // The chosen category went with its last app: back to all of them.
  const named = (c) => c.name.toLowerCase() === view.category.toLowerCase();
  if (view.category && !(view.category === NO_CATEGORY ? p.store.uncategorized !== undefined : p.store.categories.some(named))) {
    view.category = null;
    view.offset = 0;
    return load();
  }
  drawSide(p.store);
  drawUpdateAll(p.store);
  const apps = $("apps");
  const empty = $("empty");
  if (view.history) return loadHistory();
  apps.classList.remove("changes");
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
    const now = open && items.find((c) => catalogKey(c) === open.key);
    if (now) drawDetails(now);
    empty.hidden = items.length > 0;
    empty.textContent = t("No apps match.");
    pager(c.catalog.total);
    return;
  }
  $("section").hidden = true;
  $("section-note").hidden = true;
  const s = p.store;
  apps.replaceChildren(...s.apps.map(appCard));
  const shown = open && s.apps.find((a) => a.id === open.key);
  if (shown) drawDetails(shown);
  empty.hidden = s.apps.length > 0;
  empty.textContent = s.counts.all === 0 && !view.query && !view.category ? t("Your organization hasn't offered any apps yet.") : t("No apps match.");
  pager(s.total);
  again();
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
    view.history = false;
    view.offset = 0;
    banner(null);
    load();
  });
  $("prev").onclick = () => { view.offset = Math.max(0, view.offset - PAGE); load(); main.scrollTo(0, 0); };
  $("next").onclick = () => { view.offset += PAGE; load(); document.querySelector("main").scrollTo(0, 0); };
  $("details-close").onclick = () => $("details").close();
  $("refresh").onclick = check;
  // Lab screenshots and links: ?q=, ?filter=, ?unapproved=1, ?history=1
  const u = new URLSearchParams(location.search);
  if (u.get("q")) { view.query = u.get("q"); $("search").value = view.query; }
  if (u.get("filter")) view.filter = u.get("filter");
  if (u.get("history") === "1") view.history = true;
  else if (u.get("unapproved") === "1") { view.unapproved = true; $("unapproved").checked = true; }
  load();
  $("search").focus();
}

const main = document.querySelector("main");
start();
