// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { archFits, archLabel, osOf, windowsLegacy } from "./netboot";

// Same cases as mdm_netboot::arch's what_fits test.
describe("network boot architectures", () => {
  it("offers only images that fit the machine", () => {
    const efi = (arch: string) => ({ arch, platform: "efi" });
    const bios = (arch: string) => ({ arch, platform: "pcbios" });
    expect(archFits({ arch: "x86_64" }, efi("x86_64"))).toBe(true);
    expect(archFits({ arch: "x86_64" }, efi("aarch64"))).toBe(false);
    expect(archFits({ arch: "aarch64" }, efi("x86_64"))).toBe(false);
    expect(archFits({ arch: "i686" }, bios("x86_64"))).toBe(true);
    expect(archFits({ arch: "i686" }, efi("x86_64"))).toBe(false);
    expect(archFits({ arch: "x86_64" }, efi("i686"))).toBe(false);
    // Unknown on either side: offered.
    expect(archFits({}, efi("aarch64"))).toBe(true);
    expect(archFits({ arch: "x86_64" }, undefined)).toBe(true);
    expect(archFits({ arch: "x86_64" }, {})).toBe(true);
  });
  it("names them", () => {
    expect(archLabel("x86_64")).toBe("x64");
    expect(archLabel("aarch64")).toBe("Arm64");
    expect(archLabel("i686")).toBe("32-bit x86");
    expect(
      osOf({ os_family: "ubuntu", version: "24.04", arch: "aarch64" }).label,
    ).toBe("Ubuntu 24.04 · Arm64");
    expect(osOf({ os_family: "ubuntu", version: "24.04" }).label).toBe(
      "Ubuntu 24.04",
    );
  });
});

describe("Windows 7, 8 and 8.1 media", () => {
  it("is recognised as the server does", () => {
    for (const v of ["6.1.7601.17514", "6.3.9600", "7", "Windows 8.1"])
      expect(windowsLegacy(v), v).toBe(true);
    for (const v of [undefined, "", "10.0.26100.1", "11", "24H2"])
      expect(windowsLegacy(v), v).toBe(false);
  });
});
