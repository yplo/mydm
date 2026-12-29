// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { archiveValue, below, twice, type Row } from "./archiveApps";
import { isArchive, isMsix, settingTypeOf } from "./appUpdates";

const rows: Row[] = [
  { path: "app-1.0/bin/tool.exe", name: "tool", command: true, shortcut: false },
  { path: "app-1.0/gui.exe", name: "Tool Window", command: false, shortcut: true },
  { path: "other/tool.exe", name: "Tool", command: true, shortcut: false },
];

describe("apps without an installer", () => {
  it("takes paths below the chosen folder and leaves the rest out", () => {
    const v = archiveValue({ name: "Tool", kind: "zip" }, "app-1.0", rows);
    expect(v.root).toBe("app-1.0");
    expect(v.commands).toEqual([{ path: "bin/tool.exe", name: "tool" }]);
    expect(v.shortcuts).toEqual([{ path: "gui.exe", name: "Tool Window" }]);
    expect(below("app-10/x.exe", "app-1")).toBeNull();
  });
  it("names commands used twice, whatever their case", () => {
    expect(twice(rows, "")).toEqual(["Tool"]);
    expect(twice(rows, "app-1.0")).toEqual([]);
  });
  it("gives a single program no folder", () => {
    const v = archiveValue({ kind: "program" }, "", [{ path: "jq.exe", name: "jq", command: true, shortcut: false }]);
    expect(v).toEqual({ kind: "program", commands: [{ path: "jq.exe", name: "jq" }] });
  });
  it("picks the setting type from the version, not the feed", () => {
    expect(isArchive({ format: "msi" })).toBe(false);
    expect(settingTypeOf("winget", { kind: "zip", folder: "tool" })).toBe("windows.archive_app@1");
    expect(settingTypeOf("winget", { format: "msi" })).toBe("desktop.applications@1");
    const msix = { kind: "bundle", package_family_name: "A.B_8wekyb3d8bbwe" };
    expect(isArchive(msix)).toBe(false);
    expect(isMsix(msix)).toBe(true);
    expect(settingTypeOf("winget", msix)).toBe("windows.msix_app@1");
  });
});
