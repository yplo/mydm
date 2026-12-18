// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { chartHeight, fmtDay, linePath, percent, seriesOf, type TrendPoint } from "./complianceTrend";
import { fmtDate } from "./i18n";

const p = (day: string, compliant: number, devices: number, profile = ""): TrendPoint => ({
  day,
  profile_id: profile,
  devices,
  compliant,
  non_compliant: devices - compliant,
  not_reporting: 1,
  rate: devices ? compliant / devices : null,
});

describe("compliance trend", () => {
  it("keeps one profile, oldest day first", () => {
    const s = seriesOf([p("2026-12-03", 1, 2), p("2026-12-01", 2, 2), p("2026-12-02", 1, 1, "cis")], "");
    expect(s.map((x) => x.day)).toEqual(["2026-12-01", "2026-12-03"]);
  });

  it("has no rate on a day nobody reported, and rounds down like the home page", () => {
    expect(percent(p("2026-12-01", 0, 0))).toBeNull();
    expect(percent(p("2026-12-01", 2, 3))).toBe(66);
    expect(percent(p("2026-12-01", 1, 1))).toBe(100);
  });

  it("draws the last day at the right edge and 100 % at the top", () => {
    expect(linePath([p("2026-12-10", 4, 4)], "2026-12-10", 10, 900, 100)).toBe("M900.0,0.0");
  });

  it("joins following days and breaks the line on a missing day or a day without reports", () => {
    const d = linePath([p("2026-12-07", 1, 2), p("2026-12-08", 1, 2), p("2026-12-10", 1, 2), p("2026-12-11", 0, 0), p("2026-12-12", 1, 1)], "2026-12-12", 6, 500, 100);
    expect(d.match(/[ML]/g)).toEqual(["M", "L", "M", "M"]);
  });

  it("leaves out days before the range", () => {
    expect(linePath([p("2026-11-01", 1, 1)], "2026-12-12", 30, 500, 100)).toBe("");
  });
  it("shows a summary day as that day west of UTC too", () => {
    const tz = process.env.TZ;
    process.env.TZ = "America/Los_Angeles";
    try {
      // Midnight UTC would be the evening before here.
      expect(fmtDate("2026-12-17")).toBe(fmtDate(new Date(2026, 11, 16)));
      expect(fmtDay("2026-12-17")).toBe(fmtDate(new Date(2026, 11, 17)));
    } finally {
      if (tz === undefined) delete process.env.TZ;
      else process.env.TZ = tz;
    }
  });
  it("keeps the chart tall enough on a phone and as tall as before on a desktop", () => {
    expect(chartHeight(340)).toBe(140);
    expect(chartHeight(640)).toBe(160);
    expect(chartHeight(760)).toBe(190);
    expect(chartHeight(2000)).toBe(190);
  });
});
