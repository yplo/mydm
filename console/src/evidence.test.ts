// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { verifyCommand } from "./evidence";

describe("verifyCommand", () => {
  it("lists the active Ed25519 trust roots only", () => {
    const keys = [
      { kid: "trust_root-1-a", role: "trust_root", version: 1, status: "active", valid_until: "", algorithm: "ed25519", public_key: "AAA" },
      { kid: "trust_root-2-b", role: "trust_root", version: 2, status: "retired", valid_until: "", public_key: "BBB" },
      { kid: "trust_root-3-c", role: "trust_root", version: 3, status: "active", valid_until: "", algorithm: "ml-dsa-65", public_key: "CCC" },
      { kid: "command-1-d", role: "command", version: 1, status: "active", valid_until: "", public_key: "DDD" },
    ];
    expect(verifyCommand(keys)).toBe("mydmctl compliance verify-evidence <report.zip> --root trust_root-1-a:AAA");
  });
  it("shows a placeholder without keys", () => {
    expect(verifyCommand([])).toContain("--root <kid>:<public key>");
  });
});
