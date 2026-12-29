// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { canErase, confirmName, eraseProblem, linuxProfiles, type EraseInfo } from "./erase";

const info = (support: string): EraseInfo => ({ support, needs_boot_profile: false });

describe("erasing a computer", () => {
  it("is offered only where the device says it can", () => {
    expect(canErase(info("windows_reset"))).toBe(true);
    expect(canErase(info("linux_reinstall"))).toBe(true);
    for (const s of ["no", "not_reported", "phone", "something_new"]) expect(canErase(info(s))).toBe(false);
    expect(canErase(null)).toBe(false);
  });
  it("needs the device's name, and a boot profile on Linux", () => {
    expect(confirmName({ id: "1", hostname: "PC-7" })).toBe("PC-7");
    expect(confirmName({ id: "1", hostname: "" })).toBe("1");
    expect(eraseProblem("PC-7", "", false, "")).not.toBeNull();
    expect(eraseProblem("PC-7", "pc-7 ", false, "")).toBeNull();
    expect(eraseProblem("PC-7", "pc-7", true, "")).not.toBeNull();
    expect(eraseProblem("PC-7", "pc-7", true, "p")).toBeNull();
  });
  it("offers Linux profiles that are in use", () => {
    const p = (id: string, image_id: string, retired_at?: string) => ({ id, name: id, image_id, retired_at });
    const images = [
      { id: "u", os_family: "ubuntu" },
      { id: "w", os_family: "windows" },
    ];
    expect(linuxProfiles([p("a", "u"), p("b", "w"), p("c", "u", "2026-12-01"), p("d", "gone")], images).map((x) => x.id)).toEqual(["a"]);
  });
});
