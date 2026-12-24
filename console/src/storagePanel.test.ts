// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// When the Settings page warns about storage (storagePanel.tsx).

import { describe, expect, it } from "vitest";
import { budgetPercent, categoryLabel, categoryShare, deviceStorageState, growthText, projectionText, storageWarnings, type DeviceStorage, type StorageCheck } from "./storagePanel";

const GB = 1 << 30;
const base: StorageCheck = {
  at: "2026-12-06T10:00:00Z",
  actor: "system",
  mode: "report",
  volume: { total_bytes: 100 * GB, free_bytes: 50 * GB },
  budget: { limit_bytes: 10 * GB, start_bytes: 9 * GB, stop_bytes: 8 * GB, min_free_bytes: 2 * GB },
  content_bytes: 5 * GB,
  content_files: 10,
  unused_bytes: 0,
  unused_files: 0,
  over: false,
  still_over: false,
  low_space: false,
  planned_files: 0,
  planned_bytes: 0,
  deleted_files: 0,
  deleted_bytes: 0,
};

describe("storageWarnings", () => {
  it("is quiet under the budget", () => {
    expect(storageWarnings(base)).toEqual([]);
    expect(budgetPercent(base)).toBe(50);
  });
  it("suggests pruning in report mode when over", () => {
    const w = storageWarnings({ ...base, over: true, planned_files: 3, planned_bytes: GB });
    expect(w).toHaveLength(1);
    expect(w[0].tone).toBe("info");
    expect(w[0].text).toMatch(/3 unused files/);
  });
  it("says so when files in use alone pass the budget, and when space is low", () => {
    const w = storageWarnings({ ...base, over: true, still_over: true, low_space: true });
    expect(w.map((x) => x.tone)).toEqual(["bad", "bad"]);
    expect(w[1].text).toMatch(/in use/);
  });
  it("warns when the volume can't be measured", () => {
    expect(storageWarnings({ ...base, volume: null, budget: null })[0].tone).toBe("info");
    expect(budgetPercent({ ...base, budget: null })).toBeNull();
  });
});

describe("deviceStorageState", () => {
  const d: DeviceStorage = { device_id: "x", platform: "linux", own_bytes: 1, cache_bytes: 0, log_bytes: 1, freed_bytes: 0, still_over: false, low_space: false };
  it("puts low space before over budget", () => {
    expect(deviceStorageState(d).value).toBe("compliant");
    expect(deviceStorageState({ ...d, still_over: true }).value).toBe("stale");
    expect(deviceStorageState({ ...d, still_over: true, low_space: true }).value).toBe("error");
  });
});

describe("storage by category", () => {
  it("names every category the server sends, and keeps an unknown one as it is", () => {
    for (const c of ["apps", "windows_updates", "update_catalogs", "drivers", "agent_packages", "boot_images", "templates", "scripts", "images", "other"]) {
      expect(categoryLabel(c)).not.toBe(c);
    }
    expect(categoryLabel("something_new")).toBe("something_new");
  });

  it("gives each category's share of the store", () => {
    expect(categoryShare(3, 4)).toBe(75);
    expect(categoryShare(0, 0)).toBe(0);
  });
});

describe("when the budget is reached", () => {
  const p = { state: "expected", on: "2027-02-16", limit: "budget", growth_bytes_per_day: GB / 4, days_measured: 15 };
  it("says what is reached and when", () => {
    expect(projectionText(p)).toMatch(/2027.*start mark/);
    expect(projectionText({ ...p, limit: "free_space" })).toMatch(/2027.*free space/);
    expect(growthText(p)).toMatch(/256.*MB a day.*15 days/i);
  });
  it("says nothing for an older server, and keeps an unknown state quiet", () => {
    expect(projectionText(undefined)).toBeNull();
    expect(growthText(null)).toBeNull();
    expect(projectionText({ state: "something_new", days_measured: 3 })).toBeNull();
  });
  it("has words for a store that doesn't grow, and for one not measured long enough", () => {
    expect(growthText({ ...p, growth_bytes_per_day: -5 })).toMatch(/Not growing/);
    expect(projectionText({ state: "measuring", days_measured: 2 })).toMatch(/week/);
    expect(growthText({ state: "measuring", days_measured: 2 })).toBeNull();
  });
});
