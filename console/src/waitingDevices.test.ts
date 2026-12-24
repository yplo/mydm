// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { newBody, statusLabel } from "./waitingDevices";
import { NAV, navPath } from "./navTree";

describe("waiting devices", () => {
  it("sends only what was chosen, and the mode only for Android", () => {
    const f = { name: " Reception ", platform: "windows", mode: "cope_work_profile", group: "", user: null };
    expect(newBody(f)).toEqual({ name: "Reception", platform: "windows" });
    expect(newBody({ ...f, platform: "android", group: "g", user: "u" })).toEqual({
      name: "Reception",
      platform: "android",
      management_mode: "cope_work_profile",
      device_group_id: "g",
      primary_user_id: "u",
    });
  });

  it("names every status, also one it doesn't know", () => {
    expect(["no_code", "waiting", "expired"].map(statusLabel)).toEqual(["No code yet", "Waiting for its device", "Code expired"]);
    expect(statusLabel("something_new")).toBeTruthy();
  });

  it("has its page under Devices", () => {
    expect(navPath(NAV, "waiting-devices").map((n) => n.label)).toEqual(["Devices", "Waiting devices"]);
  });
});
