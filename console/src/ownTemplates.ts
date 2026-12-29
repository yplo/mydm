// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Application templates as the editor handles them (docs/design/application-templates-pre-approved-
// app-bundles.md, "Build spec: own templates"): the format of the built-in ones, the form's text
// fields turned into packages and back, and how a feed is named in a template.

export type Licence = "open_source" | "freeware" | "other";

export interface TemplateRuntime {
  key: string;
  name: string;
  source: string;
}

export interface TemplateApp {
  key: string;
  name: string;
  homepage: string;
  homepage_linux?: string;
  licence: string;
  licence_kind: Licence;
  group: string;
  windows?: { winget?: string; chocolatey?: string };
  linux?: { apt?: string[]; dnf?: string[] };
  feeds?: string[];
  /** Kept as they are: the editor doesn't change runtimes. */
  runtimes?: TemplateRuntime[];
  maturity?: string;
  note?: string;
}

export interface Template {
  app_template_format: number;
  id: string;
  name: string;
  category: string;
  licensing: Licence;
  description: string;
  apps: TemplateApp[];
}

export interface TemplateSummary extends Omit<Template, "apps" | "app_template_format"> {
  apps: number;
  windows: number;
  linux: number;
  preview: number;
  /** Its apps are installed on the devices (runtimes, host packages), not offered in the App Store. */
  installs?: boolean;
  /** An admin made it; missing from older servers. */
  own?: boolean;
  revision?: number;
  updated_by?: string;
  updated_at?: string;
}

export interface AppName {
  key: string;
  name: string;
}

export interface GroupDifference {
  group_id: string;
  group_name: string;
  revision: number;
  current_revision: number;
  applied_by: string;
  applied_at: string;
  added: AppName[];
  changed: AppName[];
  removed: AppName[];
  left_out: AppName[];
}

/** The categories a template can have (`app_templates::CATEGORIES`, and `other`). */
export const CATEGORIES = ["ai", "containers", "development", "engineering", "entertainment", "games", "graphics", "it_admin", "media", "office", "runtimes", "science", "other"];

export function emptyTemplate(): Template {
  return { app_template_format: 1, id: "", name: "", category: "other", licensing: "other", description: "", apps: [] };
}

/** Package names typed with spaces, commas or on lines of their own. */
export function packageNames(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).filter(Boolean))];
}

/** A key for a new app that no other app of the template has. */
export function newKey(name: string, taken: string[]): string {
  const base =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+/, "")
      .slice(0, 32)
      .replace(/-+$/, "") || "app";
  let key = base;
  for (let n = 2; taken.includes(key); n++) key = `${base}-${n}`;
  return key;
}

/** An app in the form: what is typed, before it is packages. A new one has no key yet. */
export interface AppRow {
  id: number;
  app: TemplateApp;
  windowsKind: "winget" | "chocolatey";
  windows: string;
  apt: string;
  dnf: string;
}

export function toRow(app: TemplateApp, id: number): AppRow {
  return {
    id,
    app,
    windowsKind: app.windows?.chocolatey ? "chocolatey" : "winget",
    windows: app.windows?.chocolatey ?? app.windows?.winget ?? "",
    apt: (app.linux?.apt ?? []).join(" "),
    dnf: (app.linux?.dnf ?? []).join(" "),
  };
}

export function newApp(): TemplateApp {
  return { key: "", name: "", homepage: "", licence: "", licence_kind: "other", group: "" };
}

/** Whether a row names something to track. */
export function hasPackage(r: AppRow): boolean {
  return !!r.windows.trim() || packageNames(r.apt + " " + r.dnf).length > 0 || (r.app.runtimes?.length ?? 0) > 0;
}

/** The template to send: rows made into apps, new apps given keys, empty fields left out. */
export function fromRows(t: Omit<Template, "apps">, rows: AppRow[]): Template {
  const taken = rows.map((r) => r.app.key).filter(Boolean);
  const apps = rows.map((r) => {
    const a: TemplateApp = { ...r.app, name: r.app.name.trim(), homepage: r.app.homepage.trim(), licence: r.app.licence.trim(), group: r.app.group.trim() };
    if (!a.key) {
      a.key = newKey(a.name, taken);
      taken.push(a.key);
    }
    delete a.windows;
    delete a.linux;
    const windows = r.windows.trim();
    if (windows) a.windows = { [r.windowsKind]: windows };
    const apt = packageNames(r.apt);
    const dnf = packageNames(r.dnf);
    if (apt.length || dnf.length) a.linux = { ...(apt.length ? { apt } : {}), ...(dnf.length ? { dnf } : {}) };
    if (!a.feeds?.length) delete a.feeds;
    if (!a.note?.trim()) delete a.note;
    return a;
  });
  return { ...t, name: t.name.trim(), description: t.description.trim(), apps };
}

interface FeedLike {
  name: string;
  kind: string;
  url: string;
  options?: { suite?: string } | null;
}

/** The kinds of feed a template app can come from. */
export const FEED_KINDS = ["winget_github", "winget_rest", "nuget_v2", "nuget_v3", "apt", "rpm"];

/** How a template names a feed: by its preset where it is one, so that another server finds its own. */
export function feedRef(feed: FeedLike, presets: (FeedLike & { id: string })[]): string {
  const url = (u: string) => u.replace(/\/+$/, "").toLowerCase();
  const p = presets.find((x) => x.kind === feed.kind && url(x.url) === url(feed.url) && (x.options?.suite ?? "") === (feed.options?.suite ?? ""));
  return p?.id ?? feed.name;
}

/** The apps ticked for applying again: everything but what the group was left without. */
export function againPicked(t: Template, d: GroupDifference): Set<string> {
  const left = new Set(d.left_out.map((a) => a.key));
  return new Set(t.apps.filter((a) => !left.has(a.key) && (!a.maturity || !d.added.some((x) => x.key === a.key))).map((a) => a.key));
}
