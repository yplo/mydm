// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The home page's counts (dashboard.tsx; docs/design/compliance-configuration.md, "Fleet dashboard").
import { describe, expect, it } from "vitest";
import { type Dashboard, inState, stateLabel } from "./dashboard";

const d: Dashboard = {
  not_seen_days: 7,
  devices: {
    total: 6,
    by_platform: [{ key: "windows", devices: 6 }],
    by_compliance: [
      { key: "compliant", devices: 3 },
      { key: "not_reporting", devices: 2 },
      { key: "non_compliant", devices: 1 },
    ],
    not_seen: 1,
    never_seen: 2,
  },
  compliance: { by_profile: [], by_group: [], not_reporting: [] },
};

describe("dashboard", () => {
  it("counts devices per state, and none for a state nobody is in", () => {
    expect(inState(d, "compliant")).toBe(3);
    expect(inState(d, "non_compliant")).toBe(1);
    expect(inState(d, "not_reporting")).toBe(2);
    expect(inState(d, "pending")).toBe(0);
  });

  it("names not reporting apart from not compliant", () => {
    expect(stateLabel("not_reporting")).not.toBe(stateLabel("non_compliant"));
    expect(stateLabel("something_new")).toBe("something_new");
  });
});
