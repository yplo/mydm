// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { expect, test } from "vitest";
import { installedIconAddress, keyPlatform } from "./appIcon";

test("an installed app's key says its platform", () => {
  expect(["win:VLC", "deb:vlc", "rpm:vlc", "pkg:vlc", "org.videolan.vlc"].map(keyPlatform)).toEqual(["windows", "linux", "linux", "freebsd", "android"]);
});

test("the address names the reported icon only where there is one", () => {
  expect(installedIconAddress({ platform: "windows", name: "A & B" })).toBe("/api/v1/installed-apps/icon?platform=windows&name=A+%26+B");
  expect(installedIconAddress({ platform: "linux", name: "vlc", icon: "ab" })).toContain("&icon=ab");
});
