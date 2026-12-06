// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { rate, scoreTone, settingId } from "./compliance";

describe("compliance helpers", () => {
  it("shows a rate, rounded down so a failure never reads 100 %", () => {
    expect(rate(8, 10)).toBe("8 of 10 (80 %)");
    expect(rate(199, 200)).toBe("199 of 200 (99 %)");
    expect(rate(0, 0)).toBe("—");
  });
  it("colours scores", () => {
    expect(scoreTone(100)).toBe("ok");
    expect(scoreTone(85)).toBe("warn");
    expect(scoreTone(40)).toBe("bad");
    expect(scoreTone(null)).toBeUndefined();
  });
  it("makes a setting id from a profile id", () => {
    expect(settingId("CIS Ubuntu 24.04 L1")).toBe("cis-ubuntu-24-04-l1");
    expect(settingId("***")).toBe("compliance");
  });
});
