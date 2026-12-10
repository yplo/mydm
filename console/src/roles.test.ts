// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { byArea, changes, roleChoices, roleName, type Role } from "./roles";

const used_by = { accounts: [], api_tokens: [], idp_groups: [] };
const roles: Role[] = [
  { key: "owner", name: "Owner", built_in: true, permissions: ["*"], used_by },
  { key: "custom:field-techs", name: "Field techs", built_in: false, permissions: ["device.view"], used_by },
];

describe("roles", () => {
  it("names custom roles by their name and falls back to the key", () => {
    expect(roleName("custom:field-techs", roles)).toBe("Field techs");
    expect(roleName("policy_author", roles)).toBe("Policy author");
    expect(roleName("custom:gone", null)).toBe("Gone");
  });

  it("offers Owner only where it may be given, then custom roles, and keeps the current one", () => {
    expect(roleChoices(roles, false, "admin")).not.toContain("owner");
    const all = roleChoices(roles, true, "admin");
    expect(all[0]).toBe("owner");
    expect(all[all.length - 1]).toBe("custom:field-techs");
    expect(roleChoices(null, false, "custom:x")).toContain("custom:x");
  });

  it("groups what a custom role may hold by area", () => {
    const p = (permission: string, area: string, assignable = true) => ({ permission, area, title: permission, assignable });
    expect(byArea([p("a.1", "A"), p("b.1", "B"), p("a.2", "A"), p("o", "Owner only", false)]).map(([a, l]) => [a, l.length])).toEqual([
      ["A", 2],
      ["B", 1],
    ]);
  });

  it("says what a change added and removed", () => {
    expect(changes(["a", "b"], ["b", "c"])).toEqual({ added: ["a"], removed: ["c"] });
  });
});
