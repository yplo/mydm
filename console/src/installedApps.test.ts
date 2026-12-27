// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps -> Catalog -> On devices, the former page Installed.
import { describe, expect, it } from "vitest";
import { installedActions } from "./installedApps";
import { NAV, navPath } from "./navTree";
import type { InstalledApp } from "./pages";
import type { InstalledMatch } from "./trackedAs";

const app = (platform = "windows", app_key = "win:notepad++"): InstalledApp => ({ platform, app_key, name: "Notepad++", devices: 3, versions: [] });
const found = (more: object = {}): InstalledMatch => ({
  platform: "windows",
  app_key: "win:notepad++",
  package: { feed_id: "f", feed_name: "winget", package_id: "Notepad++.Notepad++", name: "Notepad++", score: 100, ...more },
  catalog: null,
});
const all = { known: true, linked: false, links: true, isNew: false, can: () => true };

describe("an app devices report", () => {
  it("is tracked or linked where a package fits, and can still be added without one", () => {
    expect(installedActions(app(), { ...all, match: found() })).toEqual({ main: "track", menu: ["add", "package", "block", "remove"] });
    expect(installedActions(app(), { ...all, match: found({ source_id: "s" }) })).toEqual({ main: "link", menu: ["package", "remove"] });
  });

  it("is added to the catalog where nothing fits, or the package is blocked", () => {
    expect(installedActions(app(), all)).toEqual({ main: "add", menu: ["package", "block", "remove"] });
    expect(installedActions(app(), { ...all, match: found({ blocked: "Notepad*" }) }).main).toBe("add");
    expect(installedActions(app("android", "org.example"), all)).toEqual({ main: "add", menu: ["block", "remove"] });
  });

  it("offers no second entry for one the catalog holds, or before that is known", () => {
    expect(installedActions(app(), { ...all, linked: true })).toEqual({ main: null, menu: ["remove"] });
    expect(installedActions(app(), { ...all, match: { ...found(), package: null, catalog: { app_id: "a", name: "Notepad++" } } })).toEqual({ main: null, menu: ["package", "remove"] });
    expect(installedActions(app(), { ...all, known: false }).main).toBeNull();
    expect(installedActions(app(), { ...all, known: false, isNew: true }).main).toBe("add");
  });

  it("offers only what the account may do", () => {
    expect(installedActions(app(), { ...all, match: found(), can: () => false })).toEqual({ main: null, menu: [] });
    expect(installedActions(app(), { ...all, match: found(), can: (p) => p === "app.upload" })).toEqual({ main: "add", menu: [] });
  });
});

describe("the former page Installed", () => {
  it("opens as a view of the catalog, also from old links", () => {
    for (const route of ["apps/installed", "apps/installed/new"]) expect(navPath(NAV, route).map((n) => n.route)).toEqual(["apps", "apps"]);
  });
});
