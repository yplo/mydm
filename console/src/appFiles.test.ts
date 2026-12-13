// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The search in an app's files.
import { describe, expect, it } from "vitest";
import { searchFiles, type AppFile } from "./appFiles";

const files: AppFile[] = [
  {
    path: "C:\\Program Files\\App\\app.exe",
    builds: [
      { version: "2", sha256: "aa11", channel: "mdm", devices: 2, by: "folder", signer: { by: "Contoso" } },
      { version: "1", sha256: "bb22", channel: "mdm", devices: 1 },
    ],
  },
  { path: null, builds: [{ sha256: "cc33", channel: "unknown", devices: 0, by: "hash" }] },
];

describe("app files", () => {
  it("finds builds by hash, version or signer, and whole files by path", () => {
    expect(searchFiles(files, "BB2").map((f) => f.builds.length)).toEqual([1]);
    expect(searchFiles(files, "contoso")[0].builds[0].version).toBe("2");
    expect(searchFiles(files, "app.exe")[0].builds).toHaveLength(2);
    expect(searchFiles(files, "cc33")).toHaveLength(1);
    expect(searchFiles(files, " ")).toBe(files);
    expect(searchFiles(files, "zzz")).toEqual([]);
  });
});
