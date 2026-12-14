// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { unusedBecause } from "./updateSource";

describe("unusedBecause", () => {
  it("greys out catalog and driver settings with their own WSUS server", () => {
    for (const k of ["os_catalog.mode", "os_catalog.interval_days", "drivers.discovery", "drivers.cache_max_gb"]) {
      expect(unusedBecause(k, "wsus")).toBeTruthy();
      expect(unusedBecause(k, "mydm")).toBeNull();
      expect(unusedBecause(k, "unmanaged")).toBeNull();
    }
  });
  it("keeps each server's own fields to that server", () => {
    expect(unusedBecause("windows_update.wsus_url", "wsus")).toBeNull();
    expect(unusedBecause("windows_update.wsus_url", "mydm")).toBeTruthy();
    expect(unusedBecause("windows_update.mydm_url", "mydm")).toBeNull();
    expect(unusedBecause("windows_update.block_microsoft", "wsus")).toBeTruthy();
    expect(unusedBecause("windows_update.install", "wsus")).toBeNull();
    expect(unusedBecause("windows_update.install", "unmanaged")).toBeTruthy();
  });
  it("never greys out the choice itself or other settings", () => {
    for (const s of ["unmanaged", "mydm", "wsus"]) {
      expect(unusedBecause("windows_update.source", s)).toBeNull();
      expect(unusedBecause("os_update_rollout.trial_group", s)).toBeNull();
    }
  });
});
