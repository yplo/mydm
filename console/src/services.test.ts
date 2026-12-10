// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Add to policy on the Services page: what it writes into a policy's settings.
import { describe, expect, it } from "vitest";
import type { Setting } from "./api";
import { serviceChangeOf, withService } from "./services";

const other: Setting = { type: "desktop.firewall@1", id: "default", value: { enabled: true } };

describe("adding a service to a policy", () => {
  it("adds one Windows-only setting named after the service", () => {
    const next = withService([other], "Spooler", { startup: "disabled", state: "stopped", permissions: "" });
    expect(next).toEqual([other, { type: "windows.service@1", id: "spooler", platforms: ["windows"], value: { name: "Spooler", startup: "disabled", state: "stopped" } }]);
    expect(serviceChangeOf([other], "Spooler")).toBeUndefined();
  });
  it("changes the setting a policy has already and keeps its other options", () => {
    const had: Setting = { type: "windows.service@1", id: "spooler", platforms: ["windows"], value: { name: "Spooler", startup: "disabled", state: "stopped", recovery: { first: "restart" }, permissions: { preset: "custom", sddl: "D:(A;;GA;;;SY)" } } };
    expect(serviceChangeOf([had], "SPOOLER")).toEqual({ startup: "disabled", state: "stopped", permissions: "custom" });
    const next = withService([had, other], "spooler", { startup: "automatic", state: "", permissions: "custom" });
    expect(next).toHaveLength(2);
    expect(next[0].value).toEqual({ name: "Spooler", startup: "automatic", recovery: { first: "restart" }, permissions: { preset: "custom", sddl: "D:(A;;GA;;;SY)" } });
    expect((withService([had], "Spooler", { startup: "", state: "", permissions: "locked" })[0].value as { permissions: unknown }).permissions).toEqual({ preset: "locked" });
  });
});
