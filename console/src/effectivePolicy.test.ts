// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { changedFields, type EffectivePolicy, effectivePath, effectiveSheet, hasSets, heldLabel, heldSets, type Holding, setLabel, fieldHistory, filterRows, foldedVersions, reasonText, sameValue, sourceLabel, visibleRows } from "./effectivePolicy";

const base = { policy_id: "11111111-0000-0000-0000-000000000000", name: "Baseline", version: 3, priority: 10 };
const strict = { policy_id: "22222222-0000-0000-0000-000000000000", name: "Strict", version: 7, priority: 20 };

const eff: EffectivePolicy = {
  revision: 4,
  platform: "windows",
  sha256: "ab".repeat(32),
  policies: [
    { ...strict, settings: 1, kept: 1, overridden: 0, other_platforms: 0 },
    { ...base, settings: 2, kept: 1, overridden: 1, other_platforms: 0 },
  ],
  settings: [
    {
      type: "desktop.password@1",
      id: "default",
      value: { min_length: 14, complexity: true },
      source: strict,
      overridden: [{ type: "desktop.password@1", id: "default", value: { min_length: 8, complexity: true }, source: base, reason: "lower_priority" }],
    },
    { type: "desktop.firewall@1", id: "default", value: { enabled: true }, source: base, overridden: [] },
  ],
  other_platforms: [],
};

describe("effective policy", () => {
  it("names a source by policy and version", () => {
    expect(sourceLabel(strict)).toBe("Strict v7");
    expect(sourceLabel({ ...strict, name: null })).toBe("22222222 v7");
  });

  it("explains why a value lost, and shows unknown reasons as they are", () => {
    expect(reasonText("lower_priority")).toBe("lower priority");
    expect(reasonText("tie_broken_by_policy_id")).toBe("same priority, lost the tie");
    expect(reasonText("something_new")).toBe("something_new");
  });

  it("lists only the fields that differ from the value in effect", () => {
    const [row] = eff.settings;
    expect(changedFields(row, row.overridden[0])).toEqual([{ path: "value.min_length", kept: "14", lost: "8" }]);
    expect(sameValue(row, row.overridden[0])).toBe(false);
    expect(sameValue(row, { ...row.overridden[0], value: { complexity: true, min_length: 14 } })).toBe(true);
  });

  it("filters by text in settings, policy names and values, and by conflicts", () => {
    expect(filterRows(eff.settings, "", true).map((r) => r.type)).toEqual(["desktop.password@1"]);
    expect(filterRows(eff.settings, "firewall", false)).toHaveLength(1);
    expect(filterRows(eff.settings, "baseline", false)).toHaveLength(2);
    expect(filterRows(eff.settings, "Account", false, (t) => (t === "desktop.password@1" ? "Account passwords" : undefined))).toHaveLength(1);
  });

  it("exports a row per field with its source and the overridden values", () => {
    const s = effectiveSheet("Effective policy", eff, () => undefined);
    expect(s.header).toContain("Overridden values");
    const minLength = s.rows.find((r) => r[3] === "min_length")!;
    expect(minLength.slice(4, 9)).toEqual(["14", "", "Strict", 7, 20]);
    expect(minLength[10]).toBe("Baseline v3: 8");
    // Same value in both policies: nothing listed as overridden for that field.
    expect(s.rows.find((r) => r[3] === "complexity")![10]).toBe("");
  });
});
describe("field history", () => {
  const v = (version: number, value: unknown, type = "desktop.password@1") => ({ version, published_by: "admin", published_at: "2026-12-01T00:00:00Z", setting: value === null ? null : { type, value } });
  // Newest first, as the server sends them.
  const versions = [v(5, { min_length: 16, complexity: true }), v(4, { min_length: 14, complexity: true }), v(3, { min_length: 14 }), v(2, null), v(1, { min_length: 8 })];

  it("folds to the version in effect and the one before it", () => {
    expect(foldedVersions(versions, 4).map((x) => x.version)).toEqual([4, 3]);
    expect(foldedVersions(versions, 1).map((x) => x.version)).toEqual([1]);
    // A version not in the list (should not happen): the two newest.
    expect(foldedVersions(versions, 9).map((x) => x.version)).toEqual([5, 4]);
  });

  it("marks each field where it changed from the older version", () => {
    const rows = fieldHistory(versions);
    const min = rows.find((r) => r.path === "value.min_length")!;
    expect(min.values).toEqual(["16", "14", "14", undefined, "8"]);
    expect(min.changed).toEqual([true, false, true, true, false]);
    const present = rows.find((r) => r.path === "")!;
    expect(present.values).toEqual(["set", "set", "set", "not set", "set"]);
    const cx = rows.find((r) => r.path === "value.complexity")!;
    expect(cx.changed).toEqual([false, true, false, false, false]);
  });

  it("shows only what has a value, and only the changes when asked", () => {
    const folded = fieldHistory(foldedVersions(versions, 4));
    expect(visibleRows(folded, false).map((r) => r.path)).toEqual(["value.min_length", "value.complexity"]);
    expect(visibleRows(folded, true).map((r) => r.path)).toEqual(["value.complexity"]);
    // A new major of the type shows as a change of the type row.
    const major = fieldHistory([v(2, { min_length: 8 }, "desktop.password@2"), v(1, { min_length: 8 })]);
    expect(visibleRows(major, true).map((r) => r.path)).toEqual(["type"]);
  });
});
describe("heldLabel", () => {
  it("names the current, an older and no merged policy", () => {
    expect(heldLabel({ merged_policy_sha256: "ab".repeat(32), current: true, count: 3 })).toBe("Current merged policy");
    expect(heldLabel({ merged_policy_sha256: "0123456789abcdef0123", current: false, count: 1 })).toBe("Older merged policy 0123456789abcdef");
    expect(heldLabel({ merged_policy_sha256: null, current: false, count: 2 })).toBe("Not reported");
  });
});

describe("devices with user groups", () => {
  const office = { id: "o", name: "Office" };
  const own = { device_group: office, user_groups: [], count: 3 };
  const finance = { device_group: office, user_groups: [{ id: "f", name: "Finance" }, { id: "s", name: "Sales" }], count: 2 };
  const none = { in_sync: 0, not_yet_applied: 0, not_reported: 0 };
  const alone: Holding = { ...none, held: [], expected: [{ ...none, sha256: "aa", count: 3, groups: [own] }] };
  const both: Holding = { ...alone, expected: [...alone.expected!, { ...none, sha256: "bb", count: 2, groups: [finance] }] };

  it("explains sets only where user groups add to a device's policies", () => {
    expect(hasSets(both)).toBe(true);
    expect(hasSets(alone)).toBe(false);
    // An older server doesn't say what each device should hold.
    expect(hasSets({ ...none, held: [] })).toBe(false);
  });

  it("names the groups a set of devices gets policies from", () => {
    expect(setLabel(own)).toBe("Office only");
    expect(setLabel(finance)).toBe("Office, with user groups Finance, Sales");
    expect(setLabel({ ...own, device_group: null })).toBe("Devices without a group only");
  });

  it("tells several current policies apart, and never explains one that is no longer right", () => {
    const held = { merged_policy_sha256: "bb", current: true, count: 1 };
    expect(heldSets(held, both)).toEqual([finance]);
    expect(heldSets({ ...held, current: false }, both)).toEqual([]);
    expect(heldSets({ ...held, merged_policy_sha256: "aa" }, alone)).toEqual([]);
  });

  it("asks for a device group with the user groups picked", () => {
    expect(effectivePath({ groupId: "o" }, null)).toBe("/device-groups/o/effective-policy");
    expect(effectivePath({ groupId: "o" }, "linux", ["f", "s"])).toBe("/device-groups/o/effective-policy?platform=linux&user_groups=f,s");
    expect(effectivePath({ userGroupId: "f" }, null)).toBe("/user-groups/f/effective-policy?platform=windows");
    expect(effectivePath({ deviceId: "d" }, "linux")).toBe("/devices/d/effective-policy");
  });
});
