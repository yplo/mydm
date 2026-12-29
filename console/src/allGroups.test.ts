// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** What the "Every device group" form of a policy sends, and which rows a group's page locks. */
import { describe, expect, it } from "vitest";
import { changesOf, formOf, lockedPolicies, type AllGroupsState } from "./allGroups";

const state: AllGroupsState = { enabled: true, version: 3, priority: 20, exceptions: [{ id: "b", name: "Lab", version: null }] };

describe("changesOf", () => {
  it("sends nothing while nothing changed", () => {
    expect(changesOf(state, formOf(state))).toBeNull();
    expect(changesOf(state, { ...formOf(state), priority: " " })).toBeNull();
  });
  it("sends only what changed", () => {
    expect(changesOf(state, { ...formOf(state), version: "2" })).toEqual({ version: 2 });
    expect(changesOf(state, { ...formOf(state), priority: "-5" })).toEqual({ priority: -5 });
    expect(changesOf(state, { ...formOf(state), exceptions: [] })).toEqual({ exceptions: [] });
    expect(changesOf(state, { ...formOf(state), exceptions: ["c", "b"] })).toEqual({ exceptions: ["b", "c"] });
  });
});

describe("lockedPolicies", () => {
  it("leaves an excepted group's own assignment open", () => {
    const p = { policy_name: "x", priority: 10 };
    expect([...lockedPolicies([{ ...p, policy_id: "1", excepted: false }, { ...p, policy_id: "2", excepted: true }])]).toEqual(["1"]);
    expect(lockedPolicies(undefined).size).toBe(0);
  });
});
