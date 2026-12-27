// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which installed apps offer Remove via policy, and when the dialog lets it go ahead.
import { describe, expect, it } from "vitest";
import { canRemove, mayNeedPerson, needsSwitches, removable, splitSwitches, type Removal } from "./removeApp";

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
    const p: Removal = { policy_name: "P", reaches: [], replaces: ["app-x"], conflicts: [], groups: [], moved: 0, suggested_switches: [] };
    expect(canRemove(null)).toBe(false);
    expect(canRemove(p)).toBe(true);
    expect(canRemove({ ...p, already: "remove-x" })).toBe(false);
    expect(canRemove({ ...p, conflicts: [{ policy_id: "1", policy_name: "Q", group_name: "G" }] })).toBe(false);
  });
  it("takes switches for an uninstaller that asks questions", () => {
    const p: Removal = { policy_name: "P", reaches: [], replaces: [], conflicts: [], groups: [], moved: 0, suggested_switches: ["/S"] };
    expect(canRemove({ ...p, already: "x", removal_tool: "McAfee" }, [], true)).toBe(true);
    expect(canRemove({ ...p, already: "x", removal_tool: "McAfee", has_removal_tool: true }, [], true)).toBe(false);
    expect(canRemove({ ...p, already: "x", wants_a_person: true }, [], false, true)).toBe(true);
    expect(canRemove({ ...p, already: "x", wants_a_person: true, asks_person: true }, [], false, true)).toBe(false);
    expect(mayNeedPerson({ ...p, wants_a_person: true })).toBe(true);
    expect(mayNeedPerson({ ...p, uninstallers: { silent: 2, asks: 0, none: 0, not_reported: 0 } })).toBe(false);
    const u = (silent: number, asks: number, not_reported = 0) => ({ ...p, uninstallers: { silent, asks, none: 0, not_reported } });
    expect(needsSwitches(p)).toBe(false);
    expect(needsSwitches(u(3, 0, 1))).toBe(false);
    expect(needsSwitches(u(3, 1))).toBe(true);
    expect(needsSwitches(u(0, 0, 2))).toBe(true);
    expect(splitSwitches(" /S  --force ")).toEqual(["/S", "--force"]);
    expect(canRemove(p, ["/S"])).toBe(true);
    expect(canRemove(p, ['/S"'])).toBe(false);
    expect(canRemove({ ...p, already: "remove-x" }, ["/S"])).toBe(true);
  });
});
