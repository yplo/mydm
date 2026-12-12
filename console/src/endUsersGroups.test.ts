// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { groupsShown } from "./endUsers";

describe("identity provider groups of a device user", () => {
  it("shows up to the limit and counts the rest", () => {
    expect(groupsShown(["a", "b", "c", "d", "e"], 3)).toEqual({ shown: ["a", "b", "c"], more: 2 });
    expect(groupsShown(["a"], 3)).toEqual({ shown: ["a"], more: 0 });
  });
  it("shows all without a limit, and nothing for an older server", () => {
    expect(groupsShown(["a", "b"])).toEqual({ shown: ["a", "b"], more: 0 });
    expect(groupsShown(undefined, 3)).toEqual({ shown: [], more: 0 });
  });
});
