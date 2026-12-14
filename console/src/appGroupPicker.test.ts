// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { groupChoices, likeness, some, type Pickable } from "./appGroupPicker";

const F = (n: number) => `00000000-0000-7000-8000-${String(n).padStart(12, "0")}`;
const feeds = ["Debian 11 (bullseye)", "Debian 12 (bookworm)", "Debian 13 (trixie)", "Ubuntu 22.04 LTS (jammy)", "Ubuntu 24.04 LTS universe"];
const linux = (pkg: string, name: string, key: string): Pickable[] =>
  feeds.map((feed, i) => ({
    id: `${pkg}-${i}`,
    name,
    platform: "linux",
    identifier: `feed:${F(i)}:${pkg}`,
    family: { key, name, custom: false },
    sources: [{ feed_id: F(i), feed_name: feed, package_id: pkg }],
  }));
const win: Pickable = {
  id: "w7z",
  name: "7-Zip",
  platform: "windows",
  identifier: `feed:${F(99)}:7zip.7zip`,
  family: { key: "name:7-zip", name: "7-Zip", custom: false },
  sources: [{ feed_id: F(99), feed_name: "winget community", package_id: "7zip.7zip" }],
};
const catalog = [win, ...linux("cmake", "cmake", "name:cmake"), ...linux("7zip", "7zip", "name:7zip"), ...linux("p7zip-full", "p7zip-full", "name:p7zip-full")];

describe("grouping picker", () => {
  it("lists each group once, not each feed's row", () => {
    const c = groupChoices(win, catalog);
    expect(c.map((x) => x.name)).toEqual(["7zip", "cmake", "p7zip-full"]);
    expect(c[0].members).toHaveLength(5);
    expect(c[0].feeds).toEqual(feeds);
    expect(c[0].platforms).toEqual(["linux"]);
    expect(c[0].packages).toEqual(["7zip"]);
  });
  it("puts the same name first, ignoring case and punctuation", () => {
    expect(likeness(["7-Zip"], ["7zip"])).toBe(3);
    expect(likeness(["VLC"], ["VLC media player"])).toBe(2);
    expect(likeness(["Firefox"], ["Firefox ESR"])).toBe(2);
    expect(likeness(["Fennec F-Droid"], ["F-Droid"])).toBe(0);
    expect(likeness(["GNU Image Manipulation"], ["image-magick"])).toBe(1);
    expect(likeness(["Firefox"], ["cmake"])).toBe(0);
    // Parts of package IDs that every app has are no match.
    expect(likeness(["VLC", "org.videolan.vlc"], ["Firefox", "org.mozilla.fennec_fdroid"])).toBe(0);
    const c = groupChoices(win, catalog);
    expect(c[0].likely).toBe(3);
    expect(c[2].likely).toBe(0);
  });
  it("leaves out the app's own group", () => {
    const me = catalog.find((a) => a.id === "7zip-1")!;
    const c = groupChoices(me, catalog);
    // The same name first, then other platforms, then by name.
    expect(c.map((x) => x.name)).toEqual(["7-Zip", "cmake", "p7zip-full"]);
  });
  it("finds groups by name, package, feed and platform", () => {
    expect(groupChoices(win, catalog, "cmake").map((x) => x.name)).toEqual(["cmake"]);
    expect(groupChoices(win, catalog, "7-zip").map((x) => x.name)).toEqual(["7zip", "p7zip-full"]);
    expect(groupChoices(win, catalog, "full trixie").map((x) => x.name)).toEqual(["p7zip-full"]);
    expect(groupChoices(win, catalog, "linux").length).toBe(3);
    expect(groupChoices(win, catalog, "nothing like it")).toEqual([]);
  });
  it("shortens long lists", () => {
    expect(some(["a", "b"], 3)).toBe("a, b");
    expect(some(["a", "b", "c", "d", "e"], 3)).toBe("a, b, c +2");
  });
});
