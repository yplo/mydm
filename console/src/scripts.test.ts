// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { runSummary, type ScriptRun } from "./scripts";

describe("remote scripts", () => {
  it("sums up a run in one line", () => {
    const base: ScriptRun = {
      run_id: "r",
      device_id: "d",
      script_id: "s",
      script_version: 1,
      trigger: "manual",
      args: [],
      run_as: "system",
      state: "failed",
      queued_at: "2026-12-05T10:00:00Z",
      started_at: "2026-12-05T10:00:00Z",
      finished_at: "2026-12-05T10:00:12Z",
      exit_code: 3,
      stdout_truncated: false,
      stderr_truncated: false,
    };
    expect(runSummary(base)).toBe("exit 3 · 12 seconds");
    expect(runSummary({ ...base, finished_at: "2026-12-05T10:01:05Z", user_name: "ann" })).toBe("exit 3 · 1 min 5 s · as ann");
    expect(runSummary({ ...base, exit_code: null, started_at: null, detail: "the device was offline" })).toBe("the device was offline");
  });
});
