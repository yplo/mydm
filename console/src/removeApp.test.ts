// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which installed apps offer Remove via policy, and when the dialog lets it go ahead.
import { describe, expect, it } from "vitest";
import { canRemove, removable, type Removal } from "./removeApp";

describe("remove via policy", () => {
  it("is offered for apps, never for MyDM's own agent or an Android system app", () => {
    const a = (platform: string, app_key: string, name: string, source?: string) => removable({ platform, app_key, name, source });
    expect(a("windows", "win:Notepad++", "Notepad++ (64-bit x64)", "os")).toBe(true);
    expect(a("linux", "deb:htop", "htop", "os")).toBe(true);
    expect(a("freebsd", "pkg:htop", "htop")).toBe(true);
    expect(a("linux", "ipk:htop", "htop")).toBe(false);
    expect(a("android", "com.example.chat", "Chat", "user")).toBe(true);
    expect(a("android", "com.android.settings", "Settings", "os")).toBe(false);
    expect(a("windows", "win:{1}", "MyDM Agent")).toBe(false);
    expect(a("linux", "deb:mydm-agent-desktop", "mydm-agent-desktop")).toBe(false);
    expect(a("android", "net.yplo.mydm.agent", "Company portal")).toBe(false);
  });
  it("waits for a preview without a conflict", () => {
    const p: Removal = { policy_name: "P", reaches: [], replaces: ["app-x"], conflicts: [], groups: [], moved: 0 };
    expect(canRemove(null)).toBe(false);
    expect(canRemove(p)).toBe(true);
    expect(canRemove({ ...p, already: "remove-x" })).toBe(false);
    expect(canRemove({ ...p, conflicts: [{ policy_id: "1", policy_name: "Q", group_name: "G" }] })).toBe(false);
  });
});
