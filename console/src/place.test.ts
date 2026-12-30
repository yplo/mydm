// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a page keeps in the address must never reach the router, and never touch a page's own query.
import { describe, expect, it } from "vitest";
import { pageKey } from "./navTree";
import { keptIn, partAt, routeOf, withKept } from "./place";

describe("the place kept in the address", () => {
  it("is hidden from the router, so a tab in the path is still found after a refresh", () => {
    expect(routeOf("#/device/1/apps?inventory.apps.page=2")).toBe("device/1/apps");
    expect(routeOf("#/policies?policies.page=3")).toBe("policies");
    expect(pageKey(routeOf("#/policy/1?policy.at=policy-history"))).toBe(pageKey("policy/1"));
    expect(routeOf("")).toBe("");
  });

  it("leaves a page's own query as it was", () => {
    expect(routeOf("#/devices?seen=never&devices.page=2")).toBe("devices?seen=never");
    expect(routeOf("#/devices?app_key=a%20b")).toBe("devices?app_key=a%20b");
    expect(withKept("#/devices?seen=never", "devices.page", "2")).toBe("#/devices?seen=never&devices.page=2");
  });

  it("is written, read back and taken out again", () => {
    const at = withKept("#/apps", "catalogApps.category", "a/b & c?d");
    expect(keptIn(at, "catalogApps.category")).toBe("a/b & c?d");
    expect(routeOf(at)).toBe("apps");
    expect(withKept(at, "catalogApps.category", undefined)).toBe("#/apps");
    expect(keptIn("#/apps", "catalogApps.category")).toBeUndefined();
  });

  it("names the part at the top of the window, and none while the first one is there", () => {
    const parts = (tops: number[]) => tops.map((top, i) => ({ id: `p${i}`, top }));
    expect(partAt(parts([0, 400, 800]), 8)).toBe("");
    expect(partAt(parts([-500, -100, 300]), 8)).toBe("p1");
    expect(partAt(parts([-900, -500, 0]), 8)).toBe("p2");
    expect(partAt([], 8)).toBe("");
  });
});

// Typed text can be a person's name or a serial number: it belongs in the history entry, not the address.
describe("what is kept in the address", () => {
  const files = import.meta.glob<string>("./*.{ts,tsx}", { query: "?raw", import: "default", eager: true });
  it("always has a dot in its name, which is how the router tells it apart", () => {
    const names = Object.entries(files)
      .filter(([f]) => !f.includes(".test.") && f !== "./place.ts")
      .flatMap(([, text]) => [...text.matchAll(/useKept(?:Flag|Number)?(?:<[^>]*>)?\(["`]([^"`]+)["`]/g)].map((m) => m[1]));
    expect(names.length).toBeGreaterThan(30);
    expect(names.filter((n) => !n.includes("."))).toEqual([]);
    expect(new Set(names).size).toBe(names.length);
  });
});
