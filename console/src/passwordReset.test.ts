// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { refusalText, resetState } from "./passwordReset";

describe("password resets", () => {
  it("says in words what became of a reset", () => {
    for (const s of ["awaiting_approval", "approved", "denied", "lapsed", "sent", "not_delivered", "set", "changed", "expired", "failed", "replaced"]) {
      expect(resetState(s)).not.toBe(s);
    }
    expect(resetState("later")).toBe("later");
  });
  it("says where to go when an account can't be reset here", () => {
    expect(refusalText("vault")).toContain("vault");
    expect(refusalText("microsoft")).toContain("Microsoft");
    expect(refusalText("newer_reason")).toBe("Can't be reset here.");
  });
});
