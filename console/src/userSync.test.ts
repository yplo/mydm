// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { parseMb, usedOf } from "./userSync";

describe("settings sync limits", () => {
  it("reads a limit in MB the way the API takes it", () => {
    expect(parseMb("")).toBeNull();
    expect(parseMb("  ")).toBeNull();
    expect(parseMb("10")).toBe(10);
    expect(parseMb("0")).toBe(0);
    expect(parseMb("1024")).toBe(1024);
    expect(parseMb("1025")).toBeUndefined();
    expect(parseMb("-1")).toBeUndefined();
    expect(parseMb("1.5")).toBeUndefined();
    expect(parseMb("ten")).toBeUndefined();
  });
  it("shows the limit only when there is one", () => {
    expect(usedOf(0, 0)).not.toContain("of");
    expect(usedOf(1024, 10 * 1024 * 1024)).toContain("of");
  });
});
