// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// File paths as a folder tree.
import { describe, expect, it } from "vitest";
import { fileTree } from "./fileTree";

const tree = (...paths: string[]) => fileTree(paths.map((path) => ({ path })));

describe("file tree", () => {
  it("merges folders and joins those that hold nothing else", () => {
    const [n, ...rest] = tree("C:\\Program Files\\App\\app.exe", "c:\\program files\\APP\\updater\\gup.exe");
    expect(rest).toEqual([]);
    expect([n.name, n.path]).toEqual(["C:\\Program Files\\App", "C:\\Program Files\\App"]);
    expect(n.files.map((f) => f.name)).toEqual(["app.exe"]);
    expect(n.folders.map((f) => [f.name, f.files[0].name])).toEqual([["updater", "gup.exe"]]);
  });
  it("keeps Linux capitals apart", () => {
    const [n] = tree("/opt/App/a", "/opt/app/a");
    expect(n.name).toBe("/opt");
    expect(n.folders).toHaveLength(2);
  });
});
