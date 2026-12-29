// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Devices section of a group's effective policy, with devices whose people are in user groups.
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Holding } from "./effectivePolicy";
import { DevicesHolding } from "./effectivePolicyView";

const office = { id: "o", name: "Office" };
const h: Holding = {
  in_sync: 2,
  not_yet_applied: 1,
  not_reported: 0,
  held: [
    { merged_policy_sha256: "aa".repeat(32), current: true, count: 1 },
    { merged_policy_sha256: "bb".repeat(32), current: true, count: 1 },
    // The same hash on a device whose person left Finance.
    { merged_policy_sha256: "bb".repeat(32), current: false, count: 1 },
  ],
  expected: [
    { sha256: "aa".repeat(32), count: 2, in_sync: 1, not_yet_applied: 1, not_reported: 0, groups: [{ device_group: office, user_groups: [], count: 2 }] },
    { sha256: "bb".repeat(32), count: 1, in_sync: 1, not_yet_applied: 0, not_reported: 0, groups: [{ device_group: office, user_groups: [{ id: "f", name: "Finance" }], count: 1 }] },
  ],
};
const text = (html: string) => html.replace(/<!-- -->/g, "");

describe("devices of a group and the merged policies they should hold", () => {
  it("says which groups each merged policy comes from", () => {
    const html = text(renderToString(<DevicesHolding h={h} group="o" platform="windows" onShow={() => undefined} />));
    // Once as what devices should hold, once under the hash devices hold.
    expect(html.split("Office only")).toHaveLength(3);
    expect(html.split("Office, with user groups Finance")).toHaveLength(3);
    expect(html.split("Show the settings")).toHaveLength(3);
    expect(html).toContain("Older merged policy bbbbbbbbbbbbbbbb");
  });

  it("stays as it was without user groups, also from an older server", () => {
    for (const expected of [undefined, [h.expected![0]]]) {
      const html = text(renderToString(<DevicesHolding h={{ ...h, expected }} group="o" platform="windows" />));
      expect(html).not.toContain("Policies from");
      expect(html).not.toContain("Office");
    }
  });
});
