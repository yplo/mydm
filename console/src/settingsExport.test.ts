// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import type { JsonSchema, Setting } from "./api";
import { defaultChoices, diffSettings } from "./policyMerge";
import { checkSummary, diffSheet, fieldSchema, settingsSheet, splitRefs } from "./settingsExport";

const schemas: Record<string, JsonSchema> = {
  "desktop.password@1": {
    title: "Password",
    "x-platforms": ["windows", "linux"],
    properties: { min_length: { title: "Minimum length" }, history: { type: "array", items: { properties: { n: { title: "Item" } } } } },
  },
};
const lookup = (t: string) => schemas[t];

const profile = (rules: object[]): Setting => ({
  type: "desktop.compliance_profile@1",
  id: "baseline",
  value: { mode: "audit", profile: { id: "p", name: "Baseline", rules } },
});
const rule = (id: string, value: number, cis = "1.1.4") => ({
  id,
  title: `Rule ${id}`,
  severity: "high",
  check: { type: "security_policy", section: "System Access", key: "MinimumPasswordLength", expect: { op: "at_least", value } },
  references: [
    { framework: "cis", id: cis },
    { framework: "pci_dss_4", id: "8.3.6" },
  ],
});

describe("settings export", () => {
  it("writes a row per field with the schema's titles and platforms", () => {
    const sheet = settingsSheet("Settings", [{ type: "desktop.password@1", value: { min_length: 14, history: [{ n: 1 }] } }], lookup);
    expect(sheet.header).toEqual(["Setting", "Setting type", "Setting ID", "Platforms", "Field", "Value", "Description", "CIS control", "Other references"]);
    expect(sheet.rows).toEqual([
      ["Password", "desktop.password@1", "default", "windows, linux", "min_length", "14", "Minimum length", "", ""],
      ["Password", "desktop.password@1", "default", "windows, linux", "history[0].n", "1", "Item", "", ""],
    ]);
  });

  it("writes compliance rules one per row with their CIS control", () => {
    const sheet = settingsSheet("Settings", [profile([rule("password-length", 14)])], lookup);
    const ruleRow = sheet.rows.find((r) => r[4] === "Rule password-length")!;
    expect(ruleRow[5]).toBe("security_policy: section=System Access, key=MinimumPasswordLength, expect.op=at_least, expect.value=14");
    expect(ruleRow[6]).toBe("Rule password-length · severity: high");
    expect(ruleRow[7]).toBe("1.1.4");
    expect(ruleRow[8]).toBe("PCI DSS 4.0 8.3.6");
    // The rules aren't also written field by field.
    expect(sheet.rows.some((r) => String(r[4]).startsWith("profile.rules"))).toBe(false);
  });

  it("finds field schemas and splits references", () => {
    expect(fieldSchema(schemas["desktop.password@1"], "value.history[3].n")?.title).toBe("Item");
    expect(fieldSchema(schemas["desktop.password@1"], "value")).toBeUndefined();
    expect(splitRefs([{ framework: "cis", id: "1" }, { framework: "cis", id: "2" }, { framework: "nist_800_53r5", id: "AC-2" }])).toEqual(["1; 2", "NIST SP 800-53 Rev. 5 AC-2"]);
    expect(checkSummary({ type: "service", name: "RemoteRegistry" })).toBe("service: name=RemoteRegistry");
  });
});

describe("comparison export", () => {
  it("writes both values, the status and the choice, rules compared one by one", () => {
    const left = [{ type: "desktop.password@1", value: { min_length: 12 } }, profile([rule("a", 14), rule("b", 1)])];
    const right = [{ type: "desktop.password@1", value: { min_length: 14 } }, profile([rule("a", 15), rule("c", 1)])];
    const rows = diffSettings(left, right);
    const sheet = diffSheet(rows, defaultChoices(rows), "Left policy v1", "CIS L1", lookup);
    expect(sheet.header.slice(4, 6)).toEqual(["Left policy v1", "CIS L1"]);
    expect(sheet.rows[0]).toEqual(["Password", "desktop.password@1", "default", "min_length", "12", "14", "Different", "Left", "Minimum length", ""]);
    const rules = sheet.rows.filter((r) => String(r[3]).startsWith("Rule "));
    expect(rules.map((r) => [r[3], r[6]])).toEqual([
      ["Rule a", "Different"],
      ["Rule b", "Only on the left"],
      ["Rule c", "Only on the right"],
    ]);
    expect(rules[0][9]).toBe("1.1.4");
    const onlyDiff = diffSheet(rows, defaultChoices(rows), "L", "R", lookup, true);
    expect(onlyDiff.rows.some((r) => r[6] === "Same")).toBe(false);
  });
});
