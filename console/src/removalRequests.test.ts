// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { approvalBody, stateLabel, stateTone } from "./removalRequests";

describe("removal requests", () => {
  it("sends the unenroll options only where the platform has them", () => {
    expect(approvalBody("windows", "remove", true, "  ")).toEqual({});
    expect(approvalBody("linux", "keep", false, " ok ")).toEqual({ settings: "keep", keep_agent: true, note: "ok" });
    expect(approvalBody("android", "keep", false, "")).toEqual({});
  });

  it("names every state, and shows one it doesn't know as it is", () => {
    for (const s of ["pending", "withdrawn", "declined", "approved", "cancelled", "completed", "failed", "closed"]) {
      expect(stateLabel(s)).toBeTruthy();
    }
    expect(stateLabel("later")).toBe("later");
    expect(stateTone("completed")).toBe("done");
    expect(stateTone("approved")).toBe("pending");
  });
});
