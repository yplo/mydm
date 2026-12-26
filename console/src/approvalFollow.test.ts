// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { ownRule, ruleLine } from "./approvalFollow";

const src = (name: string, more: object) => ({ id: name, name, approval: "manual", approval_follows: false, prefs: {}, ...more }) as never;

describe("approval rules of tracked apps", () => {
  it("says where an app's rule comes from", () => {
    expect(ruleLine(src("a", { approval: "automatic", approval_follows: true }))).toBe("New versions: approved automatically (server setting)");
    expect(ruleLine(src("a", {}))).toBe("New versions: you approve them (this app's own rule)");
  });
  it("offers only apps with a rule of their own, never drivers", () => {
    const list = [src("Git", {}), src("7-Zip", { approval: "automatic" }), src("CMake", { approval_follows: true }), src("vm-tools", { prefs: { driver: true } }), src("gitlab-runner", { feed_kind: "helm" })];
    expect(ownRule(list).map((s) => s.name)).toEqual(["7-Zip", "Git"]);
  });
});
