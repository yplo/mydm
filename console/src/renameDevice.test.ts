// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { hostChange, renameBody, validHost } from "./renameDevice";

describe("renaming a device", () => {
  it("offers the host name only where the agent can change it", () => {
    const caps = { capabilities: ["set_hostname"] };
    expect(hostChange("windows", "active", caps)).toBe("yes");
    expect(hostChange("freebsd", "active", caps)).toBe("yes");
    expect(hostChange("linux", "active", { agent_version: "26.12.22" })).toBe("update_agent");
    expect(hostChange("linux", "active", undefined)).toBe("update_agent");
    expect(hostChange("android", "active", caps)).toBe("never");
    expect(hostChange("windows", "retired", caps)).toBe("never");
  });

  it("knows the host name rules", () => {
    expect(validHost("windows", "PC-0042")).toBe(true);
    expect(validHost("windows", "a".repeat(16))).toBe(false);
    expect(validHost("linux", "a".repeat(63))).toBe(true);
    for (const bad of ["", "a b", "-a", "a-", "42", "a.b", "a_b", "büro", "localhost"]) expect(validHost("linux", bad)).toBe(false);
  });

  it("sends only what was asked for", () => {
    expect(renameBody("  ", true, true)).toEqual({ name: null });
    expect(renameBody(" Front desk ", false, true)).toEqual({ name: "Front desk" });
    expect(renameBody("PC-1", true, true)).toEqual({ name: "PC-1", change_hostname: true, restart: true });
  });
});
