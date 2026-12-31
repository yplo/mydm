// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Every address the console links to must be one it opens: main.tsx falls back to Devices for an
// unknown page and Settings to its first section, so a stale link would otherwise go unnoticed.
import { describe, expect, it } from "vitest";
import { NAV, navPath, objectHref, type NavNode, type Openable } from "./navTree";
import { CLOCKS, devicesHref, parseDeviceFilter, POLICY, securityValues, SERVICES, type DeviceFilter } from "./deviceFilters";
import { parseResultFilter, resultsHref, type ResultFilter } from "./compliance";
import { auditTargetHref } from "./access";
import { settingsRedirect, TREE } from "./settingsTree";

const files = import.meta.glob<string>("./*.{ts,tsx}", { query: "?raw", import: "default", eager: true });
const sources = Object.entries(files).filter(([f]) => !f.includes(".test."));
const main = files["./main.tsx"];
const pages = new Set([...main.matchAll(/case "([a-z-]+)":/g)].map((m) => m[1]).concat("devices"));
const moved = (r: string) => settingsRedirect(r) ?? (/^(app-updates|packages|web-apps|app-control)(\/|$)/.test(r) ? "apps" : r);

describe("links in the console", () => {
  const links = sources.flatMap(([file, text]) =>
    [...text.matchAll(/(?:href=\{?|\bgo\??\.?\(|location\.hash = |location\.replace\()["`](#\/)?([a-z][a-z0-9_-]*(?:\/[^"`?]*)?)["`]/g)]
      .filter((m) => m[1] || m[0].startsWith("go"))
      .map((m) => ({ file, route: m[2] })),
  );

  it("open a page that exists", () => {
    expect(links.length).toBeGreaterThan(50);
    expect(links.filter((l) => !pages.has(moved(l.route).split("/")[0]))).toEqual([]);
  });

  it("open a Settings section or part that exists", () => {
    const ids = new Set(TREE.flatMap((g) => g.nodes.flatMap((n) => [n.id, ...n.parts.map((p) => p.id)])));
    const into = links.map((l) => moved(l.route)).filter((r) => r.startsWith("settings/"));
    expect(into.length).toBeGreaterThan(0);
    expect(into.filter((r) => !ids.has(r.split("/")[1]))).toEqual([]);
  });

  it("open each entry of the navigation at its own page", () => {
    const leaves = (list: NavNode[]): NavNode[] => list.flatMap((n) => (n.children ? leaves(n.children) : [n]));
    for (const n of leaves(NAV)) {
      expect(pages).toContain(n.route.split("/")[0]);
      expect(navPath(NAV, n.route).at(-1)).toBe(n);
    }
  });

  // Addresses built by code (template strings the patterns above can't read): each must open a
  // page that exists and come back as the same filter, so the list shows what the number counted.
  it("built for numbers and names open a page that exists, with the same filter", () => {
    const opens = (href: string) => {
      const route = href.slice(2);
      expect(pages, href).toContain(route.split("?")[0].split("/")[0]);
      expect(navPath(NAV, route).length, href).toBeGreaterThan(0);
    };
    const filters: DeviceFilter[] = [
      { compliance: "compliant" },
      { platform: "windows", seen: "not_seen" },
      { noProfileResults: true },
      { group: "00000000-0000-0000-0000-000000000001", compliance: "non_compliant" },
      ...SERVICES.map((services) => ({ services })),
      ...CLOCKS.map((clock) => ({ clock })),
      ...securityValues().map((security) => ({ platform: "linux", security })),
      { security: "stale", staleDays: 14 },
      ...POLICY.map((policy) => ({ group: "00000000-0000-0000-0000-000000000001", platform: "windows", policy })),
    ];
    for (const f of filters) {
      opens(devicesHref(f));
      expect(parseDeviceFilter(devicesHref(f).slice(2))).toEqual(f);
    }
    const results: ResultFilter[] = [{}, { state: "non_compliant" }, { profile: "cis-windows11-l1", platform: "windows", state: "unknown" }];
    for (const f of results) {
      opens(resultsHref(f));
      expect(parseResultFilter(resultsHref(f).split("?")[1])).toEqual(f);
    }
    for (const kind of ["device", "group", "user-group", "policy", "app", "end-user", "script"] as Openable[]) opens(objectHref(kind, "00000000-0000-0000-0000-000000000001"));
    const id = "00000000-0000-0000-0000-000000000001";
    opens(auditTargetHref(`device:${id}`, {})!);
    expect(auditTargetHref(`device_group:${id}`, { groups: [] })).toBeNull();
    opens(auditTargetHref(`device_group:${id}`, { groups: [id] })!);
    expect(auditTargetHref(`user:${id}`, {})).toBeNull();
  });
});
