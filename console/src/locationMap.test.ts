// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { fit, groupSpots, metresPerUnit, project, scaleBar, zoom } from "./geo";
import { distanceText, groupLabel } from "./locationMap";
import { mapSites, mapSpots } from "./location";

describe("location map", () => {
  it("projects with north at the top and keeps neighbours across the date line together", () => {
    expect(project(0, 0)).toEqual({ x: 0.5, y: 0.5 });
    expect(project(10, 0).y).toBeLessThan(0.5);
    expect(project(0, -179.9, 179.9).x).toBeGreaterThan(project(0, 179.9, 179.9).x);
    expect(Number.isFinite(project(90, 0).y)).toBe(true);
  });
  it("measures the ground: a degree of longitude is half as long at 60 degrees north", () => {
    const degree = (lat: number) => metresPerUnit(project(lat, 0).y) / 360;
    expect(degree(0)).toBeCloseTo(111_319, -1);
    expect(degree(60) / degree(0)).toBeCloseTo(0.5, 5);
  });
  it("shows every point, and at least 200 m around a single one", () => {
    const one = fit([project(1.3, 103.8)]);
    expect(one.side * metresPerUnit(one.y)).toBeCloseTo(200, 3);
    const two = [project(1.2, 103.6), project(1.5, 104.1)];
    const v = fit(two);
    for (const p of two) expect(Math.max(Math.abs(p.x - v.x), Math.abs(p.y - v.y))).toBeLessThan(v.side / 2);
    expect(fit([{ ...project(1.3, 103.8), accuracyM: 5000 }]).side).toBeGreaterThan(one.side * 40);
    expect(zoom({ x: 0.5, y: 0.5, side: 1 }, 2).side).toBe(1);
  });
  it("has a round scale bar that fits", () => {
    for (const lat of [0, 1.3, 52, 70]) {
      for (const width of [150, 900, 40_000, 3_000_000]) {
        const y = project(lat, 0).y;
        const b = scaleBar({ x: 0.5, y, side: width / metresPerUnit(y) }, 480);
        expect(b.px).toBeGreaterThan(40);
        expect(b.px).toBeLessThanOrEqual(120);
        expect(String(b.metres)).toMatch(/^[125]0*$/);
      }
    }
    expect(distanceText(500)).toBe("500 m");
    expect(distanceText(2000)).toBe("2 km");
  });
  it("draws points on top of each other as one and names the first few", () => {
    const at = (px: number, py: number) => ({ px, py });
    expect(groupSpots([at(0, 0), at(100, 0), at(5, 5)], 16).map((g) => g.length)).toEqual([2, 1]);
    expect(groupLabel(["a", "b"])).toBe("a\nb");
    expect(groupLabel(["1", "2", "3", "4", "5", "6", "7"])).toBe("1\n2\n3\n4\n5\nand 2 more");
  });
  it("leaves out reports and sites without a position", () => {
    const r = { at: "2026-12-22T01:00:00Z", trigger: "scheduled" };
    const spots = mapSpots([
      { ...r, device_id: "a", hostname: "PHONE-1", lat: 1.3, lon: 103.8, accuracy_m: 12 },
      { ...r, device_id: "b", site_name: "Depot" },
    ]);
    expect(spots).toHaveLength(1);
    expect(spots[0]).toMatchObject({ lat: 1.3, lon: 103.8, accuracyM: 12 });
    expect(spots[0]!.label).toMatch(/^PHONE-1 · /);
    const s = { bssids: [], ssids: [], subnets: [] };
    expect(mapSites([{ ...s, id: "1", name: "Depot", lat: 0, lon: 0 }, { ...s, id: "2", name: "Office" }]).map((x) => x.label)).toEqual(["Depot"]);
  });
});
