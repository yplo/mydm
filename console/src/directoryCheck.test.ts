// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { problemText, resultLines, type DirectoryCheckState } from "./directoryCheck";

const check = { running: false, next_at: "", people_total: 3, people: 3, changed: 1, missing: 0, disabled: 0, failed: 0, devices: 2, accounts_readable: true };
const state = (more: Partial<DirectoryCheckState>): DirectoryCheckState => ({ enabled: true, check, ...more });

describe("the daily check of groups", () => {
  it("names the permission to grant, and what can't run at all comes first", () => {
    const refused = { ...check, problem: "permission" };
    expect(problemText(state({}))).toBeNull();
    expect(problemText(state({ check: refused }))).toContain("GroupMember.Read.All");
    expect(problemText(state({ check: refused, unavailable: "no_secret" }))).toContain("client secret");
    expect(problemText(state({ check: { ...refused, running: true } }))).toBeNull();
  });
  it("shows a newer server's problem in that server's words", () => {
    expect(problemText(state({ check: { ...check, problem: "new" }, message: "Something new." }))).toBe("Something new.");
  });
  it("says what stayed as it was only when there is something", () => {
    expect(resultLines(check)).toHaveLength(3);
    expect(resultLines({ ...check, failed: 2 })[3]).toContain("stay as they were");
  });
});
