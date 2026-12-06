// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";

// The rule table remembers its page size.
(globalThis as { localStorage?: unknown }).localStorage ??= { getItem: () => null, setItem: () => {}, removeItem: () => {} };

describe("compliance profile editor", () => {
  it("shows the rules with their checks and deviations", async () => {
    const { ComplianceProfileEditor } = await import("./complianceProfileEditor");
    const profile = {
      id: "p",
      version: 2,
      name: "Baseline",
      rules: [
        { id: "pw-len", title: "Minimum password length", severity: "high", check: { type: "security_policy", section: "System Access", key: "MinimumPasswordLength", expect: { op: "at_least", value: 14 } } },
        { id: "telnet", title: "No telnet", check: { type: "package", name: "telnet", installed: false } },
      ],
      tailoring: [{ rule_id: "telnet", enabled: false, reason: "lab switch" }],
    };
    // Rules differ in shape, so TypeScript widens them with optional undefined fields.
    const html = renderToString(<ComplianceProfileEditor value={profile as unknown as Parameters<typeof ComplianceProfileEditor>[0]["value"]} onChange={() => {}} />);
    expect(html).toContain("Minimum password length");
    expect(html).toContain("MinimumPasswordLength");
    expect(html).toContain("Change value");
    expect(html).toContain("Deviation: lab switch");
    expect(html).toContain("1 rule turned off");
  });

  it("falls back to JSON for a value that isn't a profile yet", async () => {
    const { ComplianceProfileEditor } = await import("./complianceProfileEditor");
    const html = renderToString(<ComplianceProfileEditor value={undefined} onChange={() => {}} />);
    expect(html).toContain("<textarea");
    expect(html).toContain("Load from a file");
  });
});
