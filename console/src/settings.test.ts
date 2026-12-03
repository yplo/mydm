// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { check, type Setting } from "./settings";
import { luminance } from "./branding";

const base: Setting = {
  key: "auth.session_hours",
  category: "sign_in",
  title: "Session length",
  description: "",
  kind: { type: "integer", min: 1, max: 168, unit: "hours" },
  default: 12,
  value: 12,
  source: "default",
  version: 0,
  can_edit: true,
  edit_permission: "setting.edit_security",
  public: false,
  secret: false,
  status: "live",
};

describe("settings checks", () => {
  it("checks integer ranges", () => {
    expect(check(base, 8)).toBeNull();
    expect(check(base, 0)).toBe("At least 1");
    expect(check(base, 169)).toBe("At most 168");
    expect(check(base, 1.5)).toBe("Enter a whole number");
    expect(check(base, "")).toBe("Enter a whole number");
  });
  it("checks colours, addresses and language tags", () => {
    const color = { ...base, kind: { type: "color" as const } };
    expect(check(color, "#1f6feb")).toBeNull();
    expect(check(color, "")).toBeNull();
    expect(check(color, "blue")).not.toBeNull();
    const url = { ...base, kind: { type: "url" as const } };
    expect(check(url, "http://proxy.corp:3128")).toBeNull();
    expect(check(url, "http://user:pw@proxy")).not.toBeNull();
    const lang = { ...base, kind: { type: "language" as const } };
    expect(check(lang, "pt-BR")).toBeNull();
    expect(check(lang, "english")).not.toBeNull();
  });
  it("picks readable text on the accent colour", () => {
    expect(luminance("#ffffff")).toBeCloseTo(1);
    expect(luminance("#000000")).toBe(0);
    expect(luminance("#2f5bd3")).toBeLessThan(0.4);
  });
});
