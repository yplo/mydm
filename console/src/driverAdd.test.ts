// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Adding a driver by hand: the hardware IDs as typed and what the form refuses.
import { describe, expect, it } from "vitest";
import { hardwareIds, problems } from "./driverAdd";

const ok = { title: "Intel Net driver", version: "12.19.2.68", ids: "PCI\\VEN_8086&DEV_15BB", provider: "", cls: "" };

describe("add a driver by hand", () => {
  it("splits pasted hardware IDs and drops repeats", () => {
    expect(hardwareIds(" PCI\\A \r\n\npci\\a; USB\\B,USB\\C")).toEqual(["PCI\\A", "USB\\B", "USB\\C"]);
  });
  it("accepts what the server accepts", () => {
    expect(problems(ok)).toEqual({});
    expect(problems({ ...ok, version: "7" })).toEqual({});
  });
  it("names the field that is wrong", () => {
    expect(Object.keys(problems({ ...ok, title: " ", version: "v1.2", ids: "" }))).toEqual(["title", "version", "ids"]);
    expect(problems({ ...ok, version: "1.2.3.4.5" }).version).toBeTruthy();
    expect(problems({ ...ok, ids: "PCI\\A\nIntel card" }).ids).toContain("Intel card");
    expect(problems({ ...ok, ids: Array.from({ length: 2001 }, (_, i) => `PCI\\${i}`).join("\n") }).ids).toBeTruthy();
  });
});
