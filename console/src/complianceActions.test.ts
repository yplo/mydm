// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { planProblems, waitLabel } from "./complianceActions";

describe("compliance actions", () => {
  it("words waits", () => {
    expect(waitLabel(0)).toBe("at once");
    expect(waitLabel(48)).toBe("after 2 days");
    expect(waitLabel(5)).toBe("after 5 hours");
  });
  it("checks plans like the server", () => {
    expect(planProblems([])).toHaveLength(1);
    expect(planProblems([{ after_hours: 0, action: "notify" }])).toEqual([]);
    expect(planProblems([{ after_hours: 9000, action: "lock" }])).toHaveLength(1);
    expect(planProblems([{ after_hours: 1, action: "quarantine", vlan: "bad vlan" }])).toHaveLength(1);
    expect(planProblems([{ after_hours: 1.5, action: "lock" }])).toHaveLength(1);
  });
});
