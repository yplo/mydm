// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import core from "../../server/crates/mdm-core/src/ransomware.rs?raw";
import { actionText, programName, signText } from "./ransomware";

describe("ransomware incidents", () => {
  it("has words for every sign the agent sends", () => {
    const signs = /pub enum Sign \{([^}]*)\}/.exec(core)![1];
    const names = [...signs.matchAll(/^\s+([A-Z]\w+),/gm)].map((m) => m[1]).filter((n) => n !== "Unknown");
    expect(names.length).toBeGreaterThan(5);
    for (const n of names) {
      const sign = n.replace(/(?!^)([A-Z])/g, "_$1").toLowerCase();
      expect(signText(sign), sign).not.toBe(sign.replace(/_/g, " "));
    }
    expect(signText("a_new_sign")).toBe("a new sign");
  });

  it("says what was done", () => {
    const i = { action: "stopped", blocked: true, isolated: false };
    expect(actionText(i)).toBe("Ended and blocked");
    expect(actionText({ ...i, isolated: true })).toBe("Ended and blocked; device cut off from the network");
    expect(actionText({ ...i, action: "not_stopped" })).toBe("Not stopped");
  });

  it("names the script, else the program", () => {
    expect(programName({ program: { path: "C:\\Users\\ann\\evil.exe" } })).toBe("evil.exe");
    expect(programName({ program: { path: "/usr/bin/python3" }, script: "/home/ann/job.py" })).toBe("job.py");
  });
});
