// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { templateCategoryLabel } from "./templateCategories";
import { againPicked, CATEGORIES, emptyTemplate, feedRef, fromRows, hasPackage, newApp, newKey, packageNames, toRow, type GroupDifference, type Template } from "./ownTemplates";

describe("own application templates", () => {
  it("leaves every built-in template as it is when only opened and saved", () => {
    const dir = new URL("../../schema/app-templates/", import.meta.url);
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
      const t = JSON.parse(readFileSync(new URL(f, dir), "utf8")) as Template;
      expect(fromRows(t, t.apps.map(toRow)), f).toEqual(t);
      expect(CATEGORIES, f).toContain(t.category);
    }
  });
  it("turns typed packages into apps and gives new ones keys", () => {
    const row = { ...toRow({ ...newApp(), name: " Our Tool " }, 1), windowsKind: "chocolatey" as const, windows: " our-tool ", apt: "a, b  a" };
    const t = fromRows({ ...emptyTemplate(), name: " Ours " }, [row, { ...row, id: 2 }]);
    expect(t.name).toBe("Ours");
    expect(t.apps.map((a) => a.key)).toEqual(["our-tool", "our-tool-2"]);
    expect(t.apps[0].windows).toEqual({ chocolatey: "our-tool" });
    expect(t.apps[0].linux).toEqual({ apt: ["a", "b"] });
    expect(t.apps[0]).not.toHaveProperty("feeds");
  });
  it("knows which rows have nothing to track", () => {
    expect(hasPackage(toRow(newApp(), 1))).toBe(false);
    expect(hasPackage({ ...toRow(newApp(), 1), dnf: "vlc" })).toBe(true);
  });
  it("splits names and makes keys", () => {
    expect(packageNames(" a,b\n c ;a ")).toEqual(["a", "b", "c"]);
    expect(newKey("财务", [])).toBe("app");
    expect(newKey("7-Zip!", ["7-zip"])).toBe("7-zip-2");
  });
  it("names a feed by its preset, or by its own name", () => {
    const presets = [{ id: "debian-13", name: "Debian 13", kind: "apt", url: "https://deb.example/debian", options: { suite: "trixie" } }];
    const mine = { name: "Deb", kind: "apt", url: "https://DEB.example/debian/", options: { suite: "trixie" } };
    expect(feedRef(mine, presets)).toBe("debian-13");
    expect(feedRef({ ...mine, options: { suite: "sid" } }, presets)).toBe("Deb");
  });
  it("applies again without what the group was left without", () => {
    const app = (key: string, maturity?: string) => ({ ...newApp(), key, ...(maturity ? { maturity } : {}) });
    const t = { ...emptyTemplate(), apps: [app("had"), app("left"), app("new"), app("alpha", "alpha")] };
    const d = { added: [{ key: "new", name: "" }, { key: "alpha", name: "" }], left_out: [{ key: "left", name: "" }] } as unknown as GroupDifference;
    expect([...againPicked(t, d)]).toEqual(["had", "new"]);
  });
  it("names every category", () => {
    for (const c of CATEGORIES) expect(templateCategoryLabel(c), c).not.toBe(c);
  });
});
