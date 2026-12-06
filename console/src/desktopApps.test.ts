// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { withImportOptions } from "./desktopApps";

describe("withImportOptions", () => {
  const inno = { format: "exe", installer: "inno" as const };
  const base = { name: "WinMerge", install_args: ["/VERYSILENT", "/ALLUSERS"] };
  it("installs for all users and adds /ALLUSERS for Inno Setup", () => {
    const s = withImportOptions({ ...base, install_args: ["/VERYSILENT"] }, inno, true, true);
    expect(s.install_scope).toBe("machine");
    expect(s.remove_desktop_shortcuts).toBe(true);
    expect(s.install_args).toEqual(["/VERYSILENT", "/ALLUSERS"]);
  });
  it("drops /ALLUSERS when the package installs as built", () => {
    const s = withImportOptions(base, inno, false, false);
    expect(s.install_scope).toBe("package");
    expect(s.install_args).toEqual(["/VERYSILENT"]);
  });
  it("leaves Linux packages alone", () => {
    const deb = { name: "htop", format: "deb" };
    expect(withImportOptions(deb, { format: "deb" }, true, true)).toBe(deb);
  });
});
