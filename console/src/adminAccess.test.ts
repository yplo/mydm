// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
import { describe, expect, it } from "vitest";
import { minutesLabel, outcome, type AdminRequestRow } from "./adminAccess";

describe("temporary admin rights", () => {
  it("names durations", () => {
    expect(minutesLabel(30)).toBe("30 minutes");
    expect(minutesLabel(60)).toBe("1 hour");
    expect(minutesLabel(90)).toBe("1 h 30 min");
    expect(minutesLabel(1440)).toBe("24 hours");
  });
  it("says what happened", () => {
    const base: AdminRequestRow = {
      id: "r",
      device_id: "d",
      account_name: "ann",
      minutes: 30,
      requested_at: "2026-11-29T10:00:00Z",
      status: "pending",
      requested_by: "device:d",
    };
    expect(outcome(base)).toBe("Asked for 30 minutes");
    expect(outcome({ ...base, status: "denied", decided_by: "bob", decision_note: "no" })).toBe("Denied by bob: “no”");
    expect(outcome({ ...base, status: "removed", removed_reason: "revoked", removed_at: undefined })).toContain("revoked by an admin");
  });
});
