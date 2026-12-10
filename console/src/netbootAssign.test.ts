// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which boot profiles can be assigned to a machine that already booted, and which one it has.
import { describe, expect, it } from "vitest";
import { canAssign, knownProfile } from "./netboot";

describe("assigning boot profiles", () => {
  const ubuntu = { os_family: "ubuntu", arch: "x86_64" };
  const windows = { os_family: "windows", arch: "x86_64" };
  it("offers a new machine every OS for its processor", () => {
    const h = { arch: "x86_64", platform: "efi" };
    expect(canAssign(ubuntu, h)).toBe(true);
    expect(canAssign(windows, h)).toBe(true);
    expect(canAssign(ubuntu, { arch: "aarch64", platform: "efi" })).toBe(false);
  });
  it("keeps an enrolled device on its OS family", () => {
    expect(canAssign(ubuntu, { device: { platform: "linux" } })).toBe(true);
    expect(canAssign(windows, { device: { platform: "linux" } })).toBe(false);
    expect(canAssign(windows, { device: { platform: "windows" } })).toBe(true);
  });
  it("takes the assigned profile before the last installed one", () => {
    expect(knownProfile({ profile_id: "a", last_profile_id: "b" })).toBe("a");
    expect(knownProfile({ last_profile_id: "b" })).toBe("b");
    expect(knownProfile({})).toBeUndefined();
    expect(knownProfile(undefined)).toBeUndefined();
  });
});
