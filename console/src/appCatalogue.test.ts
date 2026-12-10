// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { appsRedirect, blockResult, type CatalogApp } from "./apps";
import { bytesLabel, refreshState } from "./appUpdates";
import { feedGroups } from "./packageBrowser";
import { appOfSetting } from "./policyApps";
import { appIdOf } from "./schemaForm";
import { draftValid, validColor, validWebUrl, type Draft } from "./webApps";

describe("app catalogue", () => {
  it("finds the catalog app a setting names, whose fields then come from the app", () => {
    expect(appIdOf({ name: "x", mdm: { app_id: "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", sha256: "a" } })).toBe("0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b");
    expect(appIdOf({ mdm: { app_id: "not an id" } })).toBeNull();
    expect(appIdOf({ mdm: {} })).toBeNull();
    expect(appIdOf(null)).toBeNull();
  });
  it("says what a block or unblock did", () => {
    const moved = [{ id: "p", name: "Office", version: 4, groups: 2 }];
    expect(blockResult("htop", "Linux blocks", true, moved, true)).toBe("htop blocked through Linux blocks; updated Office v4.");
    expect(blockResult("htop", "Linux blocks", true, [], true)).toContain("No policy uses that list yet");
    expect(blockResult("htop", "Linux blocks", true, moved, false)).toBe("htop unblocked; updated Office v4.");
    expect(blockResult("htop", "Linux blocks", false, [], true)).toContain("publish it under App control");
  });

  it("sends old app pages to their tab under Apps", () => {
    expect(appsRedirect("app-updates")).toBe("apps/updates");
    expect(appsRedirect("packages")).toBe("apps/add");
    expect(appsRedirect("web-apps")).toBe("apps/web");
    expect(appsRedirect("app-control")).toBe("apps/control");
    expect(appsRedirect("app-control/requests")).toBe("apps/control/requests");
    expect(appsRedirect("apps")).toBeNull();
    expect(appsRedirect("devices")).toBeNull();
  });

  it("works out a feed refresh's state and progress", () => {
    expect(refreshState(null)).toEqual({ state: "idle" });
    expect(refreshState({ packages: 5, refreshed_at: "2026-12-06T10:00:00Z" })).toEqual({ state: "idle" });
    expect(refreshState({ packages: 0, requested_at: "2026-12-06T10:00:00Z" })).toEqual({ state: "queued" });
    expect(refreshState({ packages: 5, refreshed_at: "2026-12-06T10:00:00Z", requested_at: "2026-12-06T11:00:00Z" })).toEqual({ state: "queued" });
    // Download counts as the first half, storing as the second.
    expect(refreshState({ packages: 0, started_at: "2026-12-06T11:00:00Z", progress: { phase: "download", bytes: 50, expected: 100 } })).toEqual({ state: "running", percent: 25 });
    expect(refreshState({ packages: 0, started_at: "2026-12-06T11:00:00Z", progress: { phase: "store", total: 200, stored: 100 } })).toEqual({ state: "running", percent: 75 });
    expect(refreshState({ packages: 0, started_at: "2026-12-06T11:00:00Z", progress: { phase: "download" } })).toEqual({ state: "running" });
    // A finished refresh after the start is idle again.
    expect(refreshState({ packages: 9, started_at: "2026-12-06T11:00:00Z", refreshed_at: "2026-12-06T11:05:00Z" })).toEqual({ state: "idle" });
  });

  it("writes sizes in readable units", () => {
    expect(bytesLabel(500)).toBe("500 B");
    expect(bytesLabel(2048)).toBe("2 KB");
    expect(bytesLabel(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(bytesLabel(3 * 1024 * 1024 * 1024)).toBe("3.00 GB");
  });

  it("groups feeds by type for the feed picker, sorted by name", () => {
    const feeds = [
      { kind: "apt", name: "Ubuntu 24.04" },
      { kind: "winget_github", name: "winget" },
      { kind: "apt", name: "Debian 12" },
      { kind: "nuget_v2", name: "Chocolatey" },
      { kind: "custom", name: "Something" },
    ];
    const g = feedGroups(feeds);
    expect(g.map(([, l]) => l.map((f) => f.name))).toEqual([["Chocolatey", "winget"], ["Debian 12", "Ubuntu 24.04"], ["Something"]]);
  });

  it("finds the catalog app a policy setting installs", () => {
    const catalog = [
      { id: "AAA", name: "Notepad++", platform: "windows", identifier: "Notepad++.Notepad++" },
      { id: "bbb", name: "Maps", platform: "android", identifier: "org.maps" },
    ] as unknown as CatalogApp[];
    expect(appOfSetting({ type: "desktop.applications@1", value: { mdm: { app_id: "aaa" } } } as never, catalog)?.name).toBe("Notepad++");
    expect(appOfSetting({ type: "android.applications@1", value: { packageName: "org.maps" } } as never, catalog)?.name).toBe("Maps");
    expect(appOfSetting({ type: "desktop.password@1", value: { packageName: "org.maps" } } as never, catalog)).toBeUndefined();
  });

  it("checks the web app form before Add is enabled", () => {
    expect(validColor("")).toBe(true);
    expect(validColor("#a1B2c3")).toBe(true);
    expect(validColor("red")).toBe(false);
    expect(validWebUrl("https://intra.example/")).toBe(true);
    expect(validWebUrl("http://intra/")).toBe(true);
    expect(validWebUrl("https://")).toBe(false);
    expect(validWebUrl("ftp://x/")).toBe(false);
    expect(validWebUrl("", true)).toBe(true);
    const d: Draft = { name: "Intranet", start_url: "https://intra/", short_name: "", description: "", publisher: "", category: "", scope: "", display: "standalone", theme_color: "", background_color: "" };
    expect(draftValid(d)).toBe(true);
    expect(draftValid({ ...d, name: " " })).toBe(false);
    expect(draftValid({ ...d, start_url: "https://" })).toBe(false);
    expect(draftValid({ ...d, theme_color: "#12" })).toBe(false);
  });
});
