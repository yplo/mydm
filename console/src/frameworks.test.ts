// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { controlSheet, expectation, frameworkLabel } from "./frameworks";

describe("compliance by framework", () => {
  it("names known frameworks and keeps others as written", () => {
    expect(frameworkLabel("ms_security_baseline")).toBe("Microsoft security baseline");
    expect(frameworkLabel("pci_dss_4")).toBe("PCI DSS 4.0");
    expect(frameworkLabel("site_policy")).toBe("site_policy");
  });

  it("puts expectations in words", () => {
    expect(expectation('{"op":"equals","value":1}')).toBe("= 1");
    expect(expectation('{"op":"equals","value":"Visitor"}')).toBe('= "Visitor"');
    expect(expectation('{"op":"between","min":1,"max":5}')).toBe("1 to 5");
    expect(expectation('{"op":"set_equals","values":["*S-1-5-32-544"]}')).toBe("*S-1-5-32-544");
    expect(expectation('{"op":"set_equals","values":[]}')).toBe("no one");
    expect(expectation('{"op":"absent"}')).toBe("not set");
    expect(expectation('{"success":true,"failure":true}')).toBe("success + failure");
    expect(expectation('{"success":false,"failure":false}')).toBe("no auditing");
    expect(expectation('{"start":"disabled","absent_ok":true}')).toBe("disabled");
    expect(expectation(null)).toBe("—");
    expect(expectation("not json")).toBe("not json");
  });

  it("builds one review row per control", () => {
    const f = { framework: "ms_security_baseline", release: "Microsoft security baseline Windows 11 25H2", devices: 3, passing: 2, failing: 1, not_reporting: 0, controls: 2, failing_controls: 1 };
    const s = controlSheet(f, [
      { release: f.release, ref_id: "Windows 11 25H2 / Account policies / MinimumPasswordLength", title: "Account policy MinimumPasswordLength = 14", expected: '{"op":"equals","value":14}', failing: 1, passing: 2, rule_ids: ["secedit:system access:minimumpasswordlength"] },
    ]);
    expect(s.header.length).toBe(s.rows[0].length);
    expect(s.rows[0][4]).toBe("= 14");
    expect(s.rows[0][5]).toBe(1);
    expect(s.name.length).toBeLessThanOrEqual(31);
  });
});
