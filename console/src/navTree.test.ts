// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { NAV, navPath, pageInfo, pageKey, visibleNav, type NavNode } from "./navTree";
import { filterGroups } from "./sideTree";
import { typesByCategory } from "./settingPicker";
import type { SettingType } from "./api";
import { t } from "./i18n";

const labels = (route: string, nodes = NAV) => navPath(nodes, route).map((n) => n.label);

describe("navigation tree", () => {
  it("keeps the sidebar to a few areas, and every page at an address of its own", () => {
    expect(NAV.length).toBeLessThanOrEqual(7);
    const leaves = (list: NavNode[]): string[] => list.flatMap((n) => (n.children ? leaves(n.children) : [n.route]));
    expect(new Set(leaves(NAV)).size).toBe(leaves(NAV).length);
  });

  it("finds the page an address is in", () => {
    expect(labels("devices")).toEqual(["Devices", "All devices"]);
    expect(labels("device/abc/inventory")).toEqual(["Devices", "All devices"]);
    expect(labels("netboot")).toEqual(["Devices", "Network boot", "Machines"]);
    expect(labels("netboot/images")).toEqual(["Devices", "Network boot", "Boot images"]);
    expect(labels("apps")).toEqual(["Apps", t("Catalog")]);
    expect(labels("app/123")).toEqual(["Apps", t("Catalog")]);
    expect(labels("apps/control")).toEqual(["Apps", "App control", "Lists"]);
    expect(labels("apps/control/events")).toEqual(["Apps", "App control", "Events"]);
    expect(labels("drivers")).toEqual(["Apps", "Driver updates", "Windows"]);
    expect(labels("drivers/freebsd")).toEqual(["Apps", "Driver updates", "FreeBSD"]);
    expect(labels("settings/vault")).toEqual(["Settings"]);
    expect(labels("about")).toEqual([]);
  });

  it("shows what a role may see and opens an area at its first page", () => {
    const nav = visibleNav(NAV, (p) => p === "group.view" || p === "audit.view");
    expect(nav.map((n) => [n.label, n.route])).toEqual([
      ["Devices", "groups"],
      ["Security", "audit"],
    ]);
  });

  it("names the page with the areas above it", () => {
    const info = pageInfo(navPath(NAV, "compliance/evidence"));
    expect(info?.title).toBe("Evidence");
    expect(info?.trail).toEqual(["Security", "Compliance"]);
    expect(info?.subtitle).toContain("Compliance profiles");
  });

  it("keeps a page with its own tree while the section changes", () => {
    expect(pageKey("device/a/inventory")).toBe(pageKey("device/a"));
    expect(pageKey("device/a")).not.toBe(pageKey("device/b"));
    expect(pageKey("settings/vault")).toBe(pageKey("settings"));
    expect(pageKey("apps/web")).not.toBe(pageKey("apps"));
  });
});

describe("trees on pages", () => {
  it("finds a section by its name, its parts or its group", () => {
    const groups = [
      { id: "a", label: "State", nodes: [{ id: "x", label: "Inventory", route: "x" }, { id: "y", label: "Services", route: "y" }] },
      { id: "b", nodes: [{ id: "z", label: "Keys", route: "z", children: [{ id: "q", label: "Certificates", route: "q" }] }] },
    ];
    const ids = (q: string) => filterGroups(groups, q).flatMap((g) => g.nodes.map((n) => n.id));
    expect(ids("inv")).toEqual(["x"]);
    expect(ids("state")).toEqual(["x", "y"]);
    expect(ids("certif")).toEqual(["z"]);
    expect(ids("nope")).toEqual([]);
    expect(filterGroups(groups, " ")).toBe(groups);
  });

  it("sorts setting types into categories, for a platform and a search", () => {
    const type = (name: string, schema: object) => ({ type: name, schema }) as unknown as SettingType;
    const items = [
      type("windows.b@1", { title: "Bravo", "x-category": "Security", "x-platforms": ["windows"] }),
      type("linux.a@1", { title: "Alpha", "x-category": "Security", "x-platforms": ["linux"] }),
      type("mdm.c@1", { title: "Charlie" }),
    ];
    const names = (q?: string, p?: string) => typesByCategory(items, q, p).map(([c, l]) => [c, ...l.map((x) => x.type)]);
    expect(names()).toEqual([["Other", "mdm.c@1"], ["Security", "linux.a@1", "windows.b@1"]]);
    expect(names("", "linux")).toEqual([["Other", "mdm.c@1"], ["Security", "linux.a@1"]]); // no platforms: every platform
    expect(names("bravo")).toEqual([["Security", "windows.b@1"]]);
    expect(typesByCategory([type("old.d@1", { title: "Old", "x-replaced-by": "mdm.c@1" })])).toEqual([]);
  });
});
