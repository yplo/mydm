// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { lastResult, mayMove, nextRun, policyState, runState, scheduleChoices, scheduleValue, type CatalogSync } from "./osCatalog";
import type { Me } from "./access";

const idle: CatalogSync = { status: "idle", mode: "automatic", interval_days: 7, waiting_for_windows_device: false, staging_running: true };

describe("Windows update catalog", () => {
  it("shows how far a run is", () => {
    expect(runState(idle)).toBeNull();
    expect(runState({ ...idle, status: "queued" })?.percent).toBeUndefined();
    const half = runState({ ...idle, status: "downloading", progress_done: 350 * 1024 * 1024, progress_total: 700 * 1024 * 1024 });
    expect(half).toEqual({ percent: 50, text: "Downloading: 350.0 MB of 700.0 MB" });
    // The size isn't known yet, or Microsoft hasn't answered.
    expect(runState({ ...idle, status: "downloading", progress_done: 2048 })).toEqual({ percent: undefined, text: "Downloading 2 KB" });
    expect(runState({ ...idle, status: "downloading" })?.text).toContain("Microsoft");
    expect(runState({ ...idle, status: "importing", progress_done: 5000, progress_total: 20000 })?.percent).toBe(25);
    // A status of a newer server still shows as running.
    expect(runState({ ...idle, status: "something_new" })).not.toBeNull();
  });

  it("says how the last run ended and when the next one is", () => {
    expect(lastResult(idle)).toBeNull();
    const at = "2026-12-12T10:00:00Z";
    expect(lastResult({ ...idle, last_result: "failed", last_finished_at: at, last_error: "HTTP 503" })).toContain("HTTP 503");
    expect(lastResult({ ...idle, last_result: "imported", last_finished_at: at, last_updates: 652 })).toContain("652");
    const now = new Date(at);
    expect(nextRun({ ...idle, mode: "manual" }, now)).toBe("Only when you start it.");
    expect(nextRun({ ...idle, waiting_for_windows_device: true }, now)).toContain("Windows device");
    expect(nextRun({ ...idle, next_run: at }, now)).toBe("Within a minute.");
    expect(nextRun({ ...idle, next_run: "2026-12-19T10:00:00Z" }, now)).toBe(new Date("2026-12-19T10:00:00Z").toLocaleString());
  });

  it("says why a policy still has an older catalog, and who may move it", () => {
    expect(policyState("ready", false)).toBe("Can be moved now");
    expect(policyState("ready", true)).toContain("by itself");
    expect(policyState("draft", false)).toContain("unpublished");
    // A state of a newer server is shown as it is.
    expect(policyState("something_new", false)).toBe("something_new");
    const me = { role: "admin", permissions: ["policy.publish", "group.assign"] } as unknown as Me;
    expect(mayMove(me)).toBe(true);
    expect(mayMove({ ...me, permissions: ["policy.publish"] })).toBe(false);
    expect(mayMove({ ...me, device_groups: ["g"] })).toBe(false);
    expect(mayMove(null)).toBe(false);
  });

  it("offers the interval set on the Settings page beside the usual ones", () => {
    expect(scheduleChoices(idle).map(([v]) => v)).toEqual(["1", "7", "14", "30", "manual"]);
    expect(scheduleChoices({ ...idle, interval_days: 10 }).map(([v]) => v)).toEqual(["1", "7", "10", "14", "30", "manual"]);
    expect(scheduleValue(idle)).toBe("7");
    expect(scheduleValue({ ...idle, mode: "manual" })).toBe("manual");
  });
});
