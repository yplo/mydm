// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the Block form starts with and how blocks are named (driverBlocks.tsx).

import { describe, expect, it } from "vitest";
import { blockLabel, choices, firstKind } from "./driverBlocks";

describe("driver blocks", () => {
  it("blocks a maker's graphics drivers as a line, other drivers one by one", () => {
    const d = { update_id: "u", title: "x", driver_class: "Video", provider: "NVIDIA" };
    expect(firstKind(d)).toBe("some");
    expect(firstKind({ ...d, provider: null })).toBe("one");
    expect(firstKind({ ...d, driver_class: "Networking" })).toBe("one");
    expect(firstKind(null)).toBe("some");
  });

  it("names what is blocked", () => {
    expect(blockLabel({ driver_class: "Display", provider: "NVIDIA" })).toBe("Display drivers from NVIDIA");
    expect(blockLabel({ driver_class: "Display" })).toBe("Display drivers");
    expect(blockLabel({ provider: "NVIDIA" })).toBe("Drivers from NVIDIA");
    expect(blockLabel({})).toBe("All drivers");
    expect(blockLabel({ update_id: "u", title: "Intel Net" })).toBe("Intel Net");
    expect(blockLabel({ update_id: "u" })).toBe("u");
  });

  it("offers each class once", () => {
    expect(choices(["Net", null, "display", "Display", ""])).toEqual(["display", "Net"]);
  });
});
