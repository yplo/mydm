// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import {
  asProfile,
  describeCheck,
  effectiveExpect,
  expectText,
  filterRules,
  frameworks,
  isEnabled,
  retypedExpect,
  setTailoring,
  tailoringProblems,
  type Profile,
} from "./complianceProfile";

const profile: Profile = {
  id: "p",
  version: 1,
  name: "Test",
  rules: [
    {
      id: "pw-len",
      title: "Minimum password length",
      severity: "high",
      check: { type: "security_policy", section: "System Access", key: "MinimumPasswordLength", expect: { op: "at_least", value: 14 } },
      references: [{ framework: "cis", id: "1.1.4" }],
    },
    {
      id: "fw-on",
      title: "Firewall on",
      check: { type: "registry", hive: "HKLM", key: "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall", value_name: "EnableFirewall", expect: { op: "equals", value: 1 } },
      references: [
        { framework: "cis", id: "9.1.1" },
        { framework: "ms_security_baseline", id: "Firewall" },
      ],
    },
    { id: "telnet", title: "No telnet", check: { type: "package", name: "telnet", installed: false } },
  ],
};

describe("compliance profile editor", () => {
  it("reads only values with rules", () => {
    expect(asProfile(profile)).toBe(profile);
    expect(asProfile({})).toBeNull();
    expect(asProfile(null)).toBeNull();
  });

  it("describes checks in one line", () => {
    expect(describeCheck(profile.rules[0].check)).toBe("[System Access] MinimumPasswordLength ≥ 14");
    expect(describeCheck(profile.rules[1].check)).toBe("HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\EnableFirewall = 1");
    expect(describeCheck(profile.rules[2].check)).toBe("telnet not installed");
    expect(describeCheck({ type: "antimalware" })).toBe("any anti-malware on");
    expect(describeCheck({ type: "antimalware", expect: { products: ["norton"] } })).toBe("anti-malware on: norton");
  });

  it("turns a rule off and back on, keeping only real deviations", () => {
    let p = setTailoring(profile, "telnet", { enabled: false, reason: "needed for the lab switch" });
    expect(isEnabled(p, "telnet")).toBe(false);
    expect(p.tailoring).toHaveLength(1);
    p = setTailoring(p, "telnet", { enabled: true });
    expect(isEnabled(p, "telnet")).toBe(true);
    expect(p.tailoring).toHaveLength(0);
    // The original value is never changed.
    expect(profile.tailoring).toBeUndefined();
  });

  it("changes an expected value with the rule's own comparison", () => {
    const e = retypedExpect(profile.rules[0].check.expect as never, "16");
    expect(e).toEqual({ op: "at_least", value: 16 });
    expect(retypedExpect(profile.rules[0].check.expect as never, "sixteen")).toBeNull();
    expect(retypedExpect({ op: "set_equals", values: ["*S-1-5-113"] }, " ")).toEqual({ op: "set_equals", values: [] });
    const p = setTailoring(profile, "pw-len", { expect: e!, reason: "company standard" });
    expect(effectiveExpect(p, p.rules[0])).toEqual({ op: "at_least", value: 16 });
    expect(expectText(effectiveExpect(p, p.rules[0]))).toBe("16");
    expect(retypedExpect({ op: "between", min: 1, max: 5 }, "2-9")).toEqual({ op: "between", min: 2, max: 9 });
  });

  it("finds tailoring the server would refuse", () => {
    const p = setTailoring(profile, "telnet", { enabled: false, reason: " " });
    expect(tailoringProblems(p)).toEqual(["telnet"]);
    expect(tailoringProblems({ ...profile, tailoring: [{ rule_id: "gone", enabled: false, reason: "x" }] })).toEqual(["gone"]);
  });

  it("filters by words, severity, framework and state", () => {
    expect(frameworks(profile)).toEqual([
      ["cis", 2],
      ["ms_security_baseline", 1],
    ]);
    const all = { q: "", severity: "", framework: "", state: "" as const };
    expect(filterRules(profile, { ...all, q: "firewall" }).map((r) => r.id)).toEqual(["fw-on"]);
    expect(filterRules(profile, { ...all, severity: "high" }).map((r) => r.id)).toEqual(["pw-len"]);
    expect(filterRules(profile, { ...all, framework: "ms_security_baseline" }).map((r) => r.id)).toEqual(["fw-on"]);
    const off = setTailoring(profile, "telnet", { enabled: false, reason: "lab" });
    expect(filterRules(off, { ...all, state: "off" }).map((r) => r.id)).toEqual(["telnet"]);
    expect(filterRules(off, { ...all, state: "changed" }).map((r) => r.id)).toEqual(["telnet"]);
    expect(filterRules(off, { ...all, q: "1.1.4" }).map((r) => r.id)).toEqual(["pw-len"]);
  });
});
