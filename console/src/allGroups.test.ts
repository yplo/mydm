// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** What the "Every device group" form of a policy sends, and which rows a group's page locks. */
import { describe, expect, it } from "vitest";
import { changesOf, formOf, lockedPolicies, userGroupBlock, type AllGroupsState } from "./allGroups";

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

describe("userGroupBlock", () => {
  const free = { defaultPolicy: false, onEvery: false, deviceGroups: [], settingTypes: ["desktop.web_app@1"], deviceOnly: (x: string) => x === "mdm.disk_encryption@1" };
  it("lets a policy without groups and device settings go to user groups", () => {
    expect(userGroupBlock(free)).toBeNull();
  });
  it("names what the server would refuse", () => {
    expect(userGroupBlock({ ...free, defaultPolicy: true })).toEqual({ why: "default" });
    expect(userGroupBlock({ ...free, onEvery: true, deviceGroups: ["Lab"] })).toEqual({ why: "every" });
    expect(userGroupBlock({ ...free, deviceGroups: ["Lab"] })).toEqual({ why: "device-groups", names: ["Lab"] });
  });
  it("puts device settings first, since taking the policy off its groups wouldn't help", () => {
    const settingTypes = ["mdm.disk_encryption@1", "desktop.web_app@1", "mdm.disk_encryption@1"];
    expect(userGroupBlock({ ...free, deviceGroups: ["Lab"], settingTypes })).toEqual({ why: "settings", types: ["mdm.disk_encryption@1"] });
  });
});
