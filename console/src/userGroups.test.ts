// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { changeText, handPicked, type Member } from "./userGroups";

const m = (id: string, by_hand: boolean, through: string[] = []): Member => ({ id, username: id, display_name: "", by_hand, through, disabled: false });

describe("user groups", () => {
  it("sends only the people picked by hand, never those the identity provider brings", () => {
    const list = [m("a", true), m("b", false, ["grp"]), m("c", true, ["grp"])];
    expect(handPicked(list, { add: "d" })).toEqual(["a", "c", "d"]);
    expect(handPicked(list, { remove: "a" })).toEqual(["c"]);
    expect(handPicked(list, { add: "a" })).toEqual(["a", "c"]);
  });
  it("says what a change does to devices", () => {
    const d = { id: "1", supported: true };
    const text = changeText({ people_added: 1, people_removed: 0, devices_gaining: [d, d], devices_losing: [] });
    expect(text).toContain("1 person joins");
    expect(text).toContain("2 devices get its policies");
  });
});
