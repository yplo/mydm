// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { JsonSchema, Setting } from "./api";
import { narrowerPlatforms, platformsOf, rulePlatforms, settingPlatforms } from "./settingPlatforms";

const schemas: Record<string, JsonSchema> = {
  "android.password@1": { "x-platforms": ["android"] },
  "desktop.compliance_profile@1": { "x-platforms": ["windows", "linux", "freebsd"] },
  "mdm.helpdesk@1": { "x-platforms": ["android", "windows", "linux", "freebsd"] },
};
const schemaFor = (x: string) => schemas[x];

describe("platforms of a policy", () => {
  it("follows the settings' own lists, not what their types could run on", () => {
    const phone: Setting[] = [
      { type: "android.password@1", value: {} },
      { type: "mdm.helpdesk@1", platforms: ["android"], value: {} },
    ];
    expect(platformsOf(phone, schemaFor)).toEqual(["android"]);
    expect(platformsOf([{ type: "desktop.compliance_profile@1", platforms: ["windows"], value: {} }], schemaFor)).toEqual(["windows"]);
  });
  it("falls back to the type's platforms, then to every platform", () => {
    expect(settingPlatforms({ type: "android.password@1", value: {} }, schemas["android.password@1"])).toEqual(["android"]);
    expect(platformsOf([{ type: "unknown@1", value: {} }], schemaFor)).toEqual(["android", "freebsd", "linux", "windows"]);
    expect(platformsOf([], schemaFor)).toEqual([]);
  });
  it("takes an imported profile's platforms from its rules", () => {
    expect(rulePlatforms([{ platforms: ["linux"] }, { platforms: ["linux"] }])).toEqual(["linux"]);
    expect(rulePlatforms([{ platforms: ["linux"] }, {}])).toBeUndefined();
    expect(rulePlatforms([])).toBeUndefined();
  });
});

describe("narrowing policies published before templates named their platforms", () => {
  const desktop = ["windows", "linux", "freebsd"];
  const templates = [{ id: "linux-compliance-baseline", platforms: ["linux"] }];
  const profile = (id: string): Setting => ({ type: "desktop.compliance_profile@1", platforms: desktop, value: { profile: { id } } });
  it("offers the platforms every setting shares", () => {
    expect(narrowerPlatforms([{ type: "android.password@1", value: {} }, { type: "mdm.helpdesk@1", value: {} }], schemaFor, templates)).toEqual(["android"]);
  });
  it("knows a bundled compliance profile by its id", () => {
    expect(narrowerPlatforms([profile("linux-compliance-baseline")], schemaFor, templates)).toEqual(["linux"]);
    expect(narrowerPlatforms([profile("own-profile")], schemaFor, templates)).toBeNull();
  });
  it("leaves narrowed and deliberately mixed policies alone", () => {
    expect(narrowerPlatforms([{ ...profile("linux-compliance-baseline"), platforms: ["linux"] }], schemaFor, templates)).toBeNull();
    expect(narrowerPlatforms([{ type: "android.password@1", value: {} }, profile("own-profile")], schemaFor, templates)).toBeNull();
    expect(narrowerPlatforms([], schemaFor, templates)).toBeNull();
  });
});

describe("bundled policy templates", () => {
  const dir = new URL("../../schema/", import.meta.url);
  const read = (path: string) => JSON.parse(readFileSync(new URL(path, dir), "utf8"));
  const files = readdirSync(new URL("templates/", dir)).filter((f) => f.endsWith(".json"));
  it.each(files)("%s makes a policy for exactly the platforms on its card", (file) => {
    const tpl = read(`templates/${file}`) as { platforms: string[]; settings: Setting[] };
    for (const s of tpl.settings) {
      expect([...settingPlatforms(s, read(`settings/${s.type}.schema.json`))].sort(), s.type).toEqual([...tpl.platforms].sort());
    }
  });
});
