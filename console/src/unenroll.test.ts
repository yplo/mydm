// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { canKeep, keptFromDetail, unenrollParams } from "./unenroll";

describe("unenroll options", () => {
  it("offers keep only to desktop agents that list the capability", () => {
    expect(canKeep("windows", { capabilities: ["unenroll_keep_settings"] })).toBe(true);
    expect(canKeep("linux", { capabilities: ["unenroll_keep_settings"] })).toBe(true);
    expect(canKeep("linux", { agent_version: "0.3.0" })).toBe(false);
    expect(canKeep("linux", undefined)).toBe(false);
    expect(canKeep("android", { capabilities: ["unenroll_keep_settings"] })).toBe(false);
  });

  it("sends only what differs from the defaults", () => {
    expect(unenrollParams("remove", true, true)).toEqual({});
    expect(unenrollParams("keep", true, true)).toEqual({ settings: "keep" });
    expect(unenrollParams("keep", false, true)).toEqual({ settings: "keep", keep_agent: true });
    expect(unenrollParams("remove", false, false)).toEqual({});
  });

  it("reads the kept settings from the acknowledgement", () => {
    expect(keptFromDetail("settings kept: linux.sysctl#a, desktop.password#default")).toEqual(["linux.sysctl#a", "desktop.password#default"]);
    expect(keptFromDetail("settings kept: windows.registry#x; some settings could not be undone: y")).toEqual(["windows.registry#x"]);
    expect(keptFromDetail("")).toEqual([]);
    expect(keptFromDetail(undefined)).toEqual([]);
  });
});
