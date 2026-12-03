// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { catalogPlatforms } from "./pages";

describe("catalogPlatforms", () => {
  it("names every platform the catalog holds, Android first", () => {
    expect(catalogPlatforms([{ platform: "linux" }, { platform: "android" }, { platform: "windows" }])).toEqual(["android", "windows", "linux"]);
    expect(catalogPlatforms([{ platform: "windows" }])).toEqual(["windows"]);
  });
  it("shows Android for an empty catalog (APK uploads)", () => {
    expect(catalogPlatforms([])).toEqual(["android"]);
    expect(catalogPlatforms(null)).toEqual(["android"]);
  });
});
