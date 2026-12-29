// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { AT_ONCE, deviceNames, driverStoreOf, request, split, whyText, type StorePackage } from "./driverStore";

const pkg = (n: number, verdict: string, why: string, size?: number): StorePackage => ({ inf: `oem${n}.inf`, original_name: "nic.inf", version: `${n}.0`, verdict, why, size });

describe("driver store", () => {
  it("is not reported by older agents, which is not the same as empty", () => {
    expect(driverStoreOf(undefined)).toBeNull();
    expect(driverStoreOf({})).toBeNull();
    expect(driverStoreOf({ packages: [] })).toEqual({ setting: {}, from_policy: false, packages: [], removed: [] });
  });

  it("offers only what the device says may go", () => {
    const s = driverStoreOf({ packages: [pkg(1, "removable", "superseded", 10), pkg(2, "kept", "in_use", 99), pkg(3, "removable", "hardware_gone", 20), pkg(4, "perhaps", "later")] })!;
    const { removable, kept, bytes } = split(s);
    expect(removable.map((p) => p.inf)).toEqual(["oem3.inf", "oem1.inf"]);
    expect(bytes).toBe(30);
    expect(kept).toHaveLength(2);
  });

  it("names packages by number, file and version", () => {
    const l = [pkg(1, "removable", "superseded", 10), pkg(2, "removable", "superseded")];
    expect(request(l, new Set(["oem2.inf", "oem9.inf"]))).toEqual([{ inf: "oem2.inf", original_name: "nic.inf", version: "2.0" }]);
    const many = Array.from({ length: 40 }, (_, n) => pkg(n, "removable", "superseded"));
    expect(request(many, new Set(many.map((p) => p.inf)))).toHaveLength(AT_ONCE);
  });

  it("names the old devices whose record goes too", () => {
    const l = [{ ...pkg(1, "removable", "hardware_gone"), devices: ["Dock", "Dock"] }, pkg(2, "removable", "superseded"), { ...pkg(3, "removable", "hardware_gone"), devices: ["Camera"] }];
    expect(deviceNames(l)).toBe("Dock, Camera");
    expect(deviceNames([l[1]])).toBe("");
  });

  it("says why in words", () => {
    expect(whyText({ why: "superseded", newer: "4.0" })).toContain("4.0");
    expect(whyText({ why: "hardware_gone", last_connected: "2026-01-02" })).toContain("2026-01-02");
    expect(whyText({ why: "device_record", last_connected: "2026-01-02" })).toContain("2026-01-02");
    expect(whyText({ why: "some_new_reason" })).toBe("some new reason");
  });
});
