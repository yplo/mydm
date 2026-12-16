// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { canForce, forceResult, type ForcedItem } from "./forceInstall";

const item = (group: string, outcome: string, rules_hold_critical = false): ForcedItem => ({
  group_id: group,
  group_name: group,
  policy_id: "p",
  policy_version: 2,
  version_code: 7,
  outcome,
  rules_hold_critical,
});

describe("force now", () => {
  it("offers the button only where it changes something", () => {
    expect(["ready", "forced", "critical", "not_installed"].filter((o) => canForce(item("a", o)))).toEqual(["ready"]);
  });
  it("counts groups once and names those whose rules still hold it back", () => {
    const r = forceResult("Hello", [item("Phones", "forced"), item("Phones", "forced"), item("Tablets", "forced", true), item("Other", "unchanged", true)]);
    expect(r).toContain("2 groups");
    expect(r).toContain("The download rules of Tablets make");
    expect(r).not.toContain("Other");
  });
  it("says when nothing changed", () => {
    expect(forceResult("Hello", [item("Phones", "unchanged")])).toContain("Nothing changed");
  });
});
