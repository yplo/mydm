// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The Linux, Windows and FreeBSD enrollment one-liners of the Enrollment page, are shown one block per system, each with its own hash.

import { describe, expect, it } from "vitest";
import { oneLinerRows, unsignedState } from "./oneLiners";

const c = {
  linux_bash: "curl … linux",
  windows_powershell: "iwr … windows",
  freebsd_sh: "fetch … freebsd",
  linux_script_sha256: "a".repeat(64),
  windows_script_sha256: "b".repeat(64),
};

describe("oneLinerRows", () => {
  it("puts this computer's system first and keeps each hash with its command", () => {
    const w = oneLinerRows(c, true);
    expect(w.map((r) => r.platform)).toEqual(["windows", "linux", "freebsd"]);
    expect(w[0]).toMatchObject({ command: c.windows_powershell, sha256: c.windows_script_sha256 });
    expect(w[1]).toMatchObject({ command: c.linux_bash, sha256: c.linux_script_sha256 });
    expect(oneLinerRows(c, false).map((r) => r.platform)).toEqual(["linux", "windows", "freebsd"]);
  });
  it("never shows a hash as a command of its own", () => {
    const cmds = oneLinerRows(c, false).map((r) => r.command);
    expect(cmds).not.toContain(c.linux_script_sha256);
    expect(cmds).not.toContain(c.windows_script_sha256);
  });
  it("leaves FreeBSD out when an older server sends no command for it", () => {
    const { freebsd_sh: _, ...old } = c;
    expect(oneLinerRows(old, false).map((r) => r.platform)).toEqual(["linux", "windows"]);
  });
});

describe("unsignedState", () => {
  it("says when the Windows command would stop", () => {
    const unsigned = ["msi-x86_64"];
    expect(unsignedState({ unsigned, unsigned_allowed: false, refused: true })).toBe("refused");
    expect(unsignedState({ unsigned, unsigned_allowed: false, refused: false })).toBe("partly");
    expect(unsignedState({ unsigned, unsigned_allowed: true, refused: false })).toBe("allowed");
    expect(unsignedState({ unsigned: [], unsigned_allowed: false, refused: false })).toBeNull();
    expect(unsignedState(undefined)).toBeNull(); // older server
  });
});
