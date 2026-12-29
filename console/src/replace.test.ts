// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { devicesHref, deviceFilterQuery, filterChips, parseDeviceFilter } from "./deviceFilters";
import { commandRows, openActions, replaceBody, replaceProblem, type ReplaceForm } from "./replace";

const base: ReplaceForm = { method: "token", serial: "", retireOld: "wipe_on_contact", overlapDays: 7, hours: 72 };

describe("replace device form", () => {
  it("shows only the command of the old device's system", () => {
    const c = { linux_bash: "curl", windows_powershell: "iwr", freebsd_sh: "fetch", linux_script_sha256: "a", windows_script_sha256: "b" };
    for (const [platform, command] of [["windows", "iwr"], ["linux", "curl"], ["freebsd", "fetch"]]) {
      expect(commandRows(c, platform!).map((r) => r.command)).toEqual([command]);
    }
    expect(commandRows(undefined, "windows")).toEqual([]);
  });
  it("sends only what differs from the server's defaults", () => {
    expect(replaceBody(base)).toEqual({ method: "token", retire_old: "wipe_on_contact" });
    expect(replaceBody({ ...base, method: "serial", serial: " SN-1234 ", retireOld: "overlap", overlapDays: 3, hours: 24 })).toEqual({
      method: "serial",
      serial: "SN-1234",
      retire_old: "overlap",
      overlap_days: 3,
      expires_in_hours: 24,
    });
  });
  it("names the boot profile only when the old computer is erased", () => {
    expect(replaceBody({ ...base, profileId: "p1" }).boot_profile_id).toBe("p1");
    expect(replaceBody({ ...base, retireOld: "retire", profileId: "p1" }).boot_profile_id).toBeUndefined();
  });
  it("offers what the status allows, and nothing for one it doesn't know", () => {
    expect(openActions("waiting_approval")).toEqual(["approve", "deny", "cancel"]);
    expect(openActions("approved")).toEqual(["start", "cancel"]);
    expect(openActions("pending")).toEqual(["cancel"]);
    expect(openActions("enrolled")).toEqual([]);
    expect(openActions("something new")).toEqual([]);
  });
  it("filters the device list by replacements that wait for approval", () => {
    expect(devicesHref({ replacement: true })).toBe("#/devices?replacement=waiting");
    expect(parseDeviceFilter("devices?replacement=waiting")).toEqual({ replacement: true });
    expect(deviceFilterQuery({ replacement: true })).toBe("&replacement=waiting");
    expect(filterChips({ replacement: true })[0]!.without).toEqual({});
  });
  it("needs a serial for the serial method and sane numbers", () => {
    expect(replaceProblem(base)).toBeNull();
    expect(replaceProblem({ ...base, method: "serial", serial: "ab" })).not.toBeNull();
    expect(replaceProblem({ ...base, retireOld: "overlap", overlapDays: 0 })).not.toBeNull();
    expect(replaceProblem({ ...base, hours: 1000 })).not.toBeNull();
  });
});
