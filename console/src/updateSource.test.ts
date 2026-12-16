// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { placement, unusedBecause } from "./updateSource";

describe("unusedBecause", () => {
  it("greys out catalog and driver settings with their own WSUS server", () => {
    for (const k of ["os_catalog.mode", "os_catalog.interval_days", "drivers.discovery", "drivers.cache_max_gb"]) {
      expect(unusedBecause(k, "wsus")).toBeTruthy();
      expect(unusedBecause(k, "mydm")).toBeNull();
      expect(unusedBecause(k, "unmanaged")).toBeNull();
    }
  });
  it("never greys out the choice itself or other settings", () => {
    for (const s of ["unmanaged", "mydm", "wsus"]) {
      expect(unusedBecause("windows_update.source", s)).toBeNull();
      expect(unusedBecause("os_update_rollout.trial_group", s)).toBeNull();
    }
  });
});

describe("placement", () => {
  const keys = ["source", "wsus_url", "mydm_url", "install", "install_hour", "block_microsoft"];
  const where = (source: string, install: string, place: string) => keys.filter((k) => placement(`windows_update.${k}`, source, install) === place);

  it("asks nothing about a WSUS server for MyDM's own function", () => {
    expect(where("mydm", "automatic", "shown")).toEqual(["source", "install", "install_hour"]);
    expect(where("mydm", "automatic", "advanced")).toEqual(["mydm_url", "block_microsoft"]);
  });
  it("shows the address with their own WSUS server", () => {
    expect(where("wsus", "automatic", "shown")).toEqual(["source", "wsus_url", "install", "install_hour"]);
    expect(where("wsus", "automatic", "advanced")).toEqual([]);
  });
  it("shows only the choice while updates aren't managed", () => {
    expect(where("unmanaged", "automatic", "shown")).toEqual(["source"]);
    expect(where("unmanaged", "automatic", "advanced")).toEqual([]);
  });
  it("asks for an hour only when updates install at one", () => {
    expect(where("mydm", "notify", "shown")).toEqual(["source", "install"]);
  });
  it("leaves other settings alone", () => {
    expect(placement("os_catalog.mode", "unmanaged", undefined)).toBe("shown");
  });
});
