// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Grouping the catalog by app, and what "All platforms" ticks.
import { describe, expect, it } from "vitest";
import { allPlatforms, byPlatform, groupApps, type PackageMatch } from "./appFamilies";

const firefox = { key: "known:firefox", name: "Firefox", custom: false };
const m = (feed: string, kind: string, platform: string, match: PackageMatch["match"], more: Partial<PackageMatch> = {}): PackageMatch => ({
  feed_id: feed,
  feed_name: feed,
  feed_kind: kind,
  platform,
  package_id: "firefox",
  name: "firefox",
  match,
  ...more,
});

describe("groupApps", () => {
  it("puts the same app of several platforms in one group", () => {
    const g = groupApps([
      { id: "1", name: "Fennec F-Droid", family: firefox },
      { id: "2", name: "htop", family: { key: "name:htop", name: "htop", custom: false } },
      { id: "3", name: "Mozilla Firefox", family: firefox },
    ]);
    expect(g.map((x) => [x.name, x.members.map((a) => a.id)])).toEqual([
      ["Firefox", ["1", "3"]],
      ["htop", ["2"]],
    ]);
  });
  it("keeps an app's own name when it is alone, and works without families", () => {
    expect(groupApps([{ id: "1", name: "Fennec F-Droid", family: firefox }])[0].name).toBe("Fennec F-Droid");
    expect(groupApps([{ id: "1", name: "A" }, { id: "2", name: "A" }])).toHaveLength(2);
  });
});

describe("allPlatforms", () => {
  const list = [
    m("debian", "apt", "linux", "asked"),
    m("fedora", "rpm", "linux", "known"),
    m("choco", "nuget_v2", "windows", "known"),
    m("winget", "winget_github", "windows", "known"),
    m("fdroid", "fdroid", "android", "known"),
    m("other", "apt", "linux", "name"),
  ];
  it("takes every Linux feed and one package each for Windows and Android", () => {
    expect(allPlatforms(list).map((x) => x.feed_id)).toEqual(["debian", "fedora", "winget", "fdroid", "other"]);
  });
  it("leaves out platforms that are tracked already and blocked packages", () => {
    const l = list.map((x) => (x.feed_id === "choco" ? { ...x, source_id: "s" } : x.feed_id === "fedora" ? { ...x, blocked: "fire*" } : x));
    expect(allPlatforms(l).map((x) => x.feed_id)).toEqual(["debian", "fdroid", "other"]);
  });
  it("keeps the feed asked for", () => {
    const l = [m("choco", "nuget_v2", "windows", "asked"), m("winget", "winget_github", "windows", "known")];
    expect(allPlatforms(l).map((x) => x.feed_id)).toEqual(["choco"]);
  });
  it("reaches the other platforms of an app MyDM only knows by name", () => {
    // aria2 and htop: no feed's package is in known.json, so every match but the asked one is by name.
    const l = [
      m("winget", "winget_github", "windows", "asked", { package_id: "aria2.aria2" }),
      m("choco", "nuget_v2", "windows", "name"),
      m("debian", "apt", "linux", "name"),
      m("fedora", "rpm", "linux", "name"),
      m("fdroid", "fdroid", "android", "name"),
    ];
    expect(allPlatforms(l).map((x) => x.feed_id)).toEqual(["winget", "debian", "fedora", "fdroid"]);
  });
  it("prefers a known package to one that only shares the name", () => {
    const l = [m("debian", "apt", "linux", "asked"), m("winget", "winget_github", "windows", "name", { package_id: "Fork.Firefox" }), m("choco", "nuget_v2", "windows", "known")];
    expect(allPlatforms(l).map((x) => x.feed_id)).toEqual(["debian", "choco"]);
  });
  it("prefers the same maker, then the same version, to the name alone", () => {
    const rest = [m("a", "nuget_v2", "windows", "likely"), m("winget", "winget_github", "windows", "name")];
    expect(allPlatforms([m("debian", "apt", "linux", "asked"), ...rest]).map((x) => x.feed_id)).toEqual(["debian", "a"]);
    expect(allPlatforms([m("debian", "apt", "linux", "asked"), ...rest, m("b", "nuget_v2", "windows", "maker")]).map((x) => x.feed_id)).toEqual(["debian", "b"]);
  });
  it("is empty when everything is tracked", () => {
    expect(allPlatforms([m("debian", "apt", "linux", "asked", { source_id: "a" }), m("winget", "winget_github", "windows", "name", { source_id: "b" })])).toEqual([]);
  });
  it("takes one package of a Linux feed", () => {
    const l = [m("debian", "apt", "linux", "asked"), m("alpine", "alpine", "linux", "known"), m("alpine", "alpine", "linux", "known", { package_id: "firefox-esr" })];
    expect(allPlatforms(l).map((x) => [x.feed_id, x.package_id])).toEqual([["debian", "firefox"], ["alpine", "firefox"]]);
  });
});

it("lists platforms in the usual order", () => {
  expect(byPlatform([m("a", "fdroid", "android", "known"), m("b", "apt", "linux", "known"), m("c", "nuget_v2", "windows", "known")]).map(([p]) => p)).toEqual(["windows", "linux", "android"]);
});
