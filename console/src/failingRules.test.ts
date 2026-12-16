// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The failing-rule report's filters and export (docs/design/compliance-configuration.md, "Failing-rule report").
import { describe, expect, it } from "vitest";
import { devicesCut, devicesSheet, EXPORT_RULE_LIMIT, failingShare, failingSheet, filterQuery, type FailingRules, rulesCut } from "./failingRules";

const report: FailingRules = {
  items: [
    { rule_id: "ip_forward", devices: 3, profile_id: "cis-linux-l1", title: "IP forwarding off", reporting: 4 },
    { rule_id: "firewall", devices: 1, profile_id: "win-base", title: null, reporting: 0 },
  ],
  not_reporting: [{ platform: "windows", devices: 2 }],
};

describe("failing rules", () => {
  it("asks only for the filters that are set", () => {
    expect(filterQuery({ profile: "", group: "", platform: "" })).toBe("");
    expect(filterQuery({ profile: "p", group: "", platform: "linux" }, { limit: "5" })).toBe("?profile_id=p&platform=linux&limit=5");
  });

  it("gives the share of the reporting devices", () => {
    expect(failingShare(report.items[0])).toBe(75);
    expect(failingShare(report.items[1])).toBe(0);
  });

  it("exports the rules, the devices that report nothing and the scope", () => {
    const s = failingSheet(report, () => "Laptops", { profile: "", group: "g1", platform: "" });
    expect(s.rows).toHaveLength(4);
    expect(s.rows[0]).toEqual(["cis-linux-l1", "ip_forward", "IP forwarding off", 3, 4, 75]);
    // Not reporting is its own row with no failing count: such devices never count as failing.
    expect(s.rows[2][3]).toBeNull();
    expect(s.rows[2][4]).toBe(2);
    expect(String(s.rows[3][1])).toContain("Laptops");
  });

  it("exports the devices behind a rule", () => {
    const s = devicesSheet(report.items[0], [
      { device_id: "d1", hostname: null, platform: "linux", profile_id: "cis-linux-l1", profile_version: 2, actual: "1", detail: null, checked_at: "2026-12-16T00:00:00Z" },
    ]);
    expect(s.name).toBe("ip_forward");
    expect(s.rows[0][0]).toBe("d1");
    expect(s.rows[0][5]).toBe("1");
  });
});

describe("limits", () => {
  it("says when the rules were cut at the limit", () => {
    expect(rulesCut(499, 500)).toBeNull();
    expect(rulesCut(500, 500)).toContain("500");
    const many: FailingRules = { items: Array.from({ length: EXPORT_RULE_LIMIT }, (_, i) => ({ rule_id: `r${i}`, devices: 1, profile_id: "p", reporting: 1 })), not_reporting: [] };
    const s = failingSheet(many, () => "", { profile: "", group: "", platform: "" });
    // The note is the page's own sentence (numbers formatted for the reader, e.g. "1,000").
    expect(s.rows[s.rows.length - 1][1]).toBe(rulesCut(EXPORT_RULE_LIMIT, EXPORT_RULE_LIMIT));
  });

  it("says how many devices a rule has beyond the list", () => {
    const rule = report.items[0];
    expect(devicesCut(3, rule)).toBeNull();
    expect(devicesCut(2, rule)).toBe("Only 2 of 3 devices are listed.");
    const s = devicesSheet(rule, []);
    expect(s.rows[0][1]).toBe("Only 0 of 3 devices are listed.");
  });
});
