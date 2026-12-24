// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { JsonSchema, Setting } from "./api";
import { defaultPlatforms, editable, narrowerPlatforms, platformsOf, possiblePlatforms, rulePlatforms, settingPlatforms } from "./settingPlatforms";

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
  // A single-platform template: every setting reaches exactly its platform. A unified template
  // (several platforms): each setting reaches some of them and none other, and together they
  // cover all (docs/design/policy-stacking.md "The untrusted device template"); mdm-api's
  // every_template_validates checks the same.
  it.each(files)("%s makes a policy for exactly the platforms on its card", (file) => {
    const tpl = read(`templates/${file}`) as { platforms: string[]; settings: Setting[] };
    const card = [...tpl.platforms].sort();
    const covered = new Set<string>();
    for (const s of tpl.settings) {
      const reach = [...settingPlatforms(s, read(`settings/${s.type}.schema.json`))].sort();
      if (card.length === 1) expect(reach, s.type).toEqual(card);
      else expect(reach.length > 0 && reach.every((p) => card.includes(p)), `${s.type} ${s.id ?? ""}: ${reach}`).toBe(true);
      reach.forEach((p) => covered.add(p));
    }
    expect([...covered].sort()).toEqual(card);
  });
});

describe("the CA certificate setting shared with Android", () => {
  const ca = { type: "desktop.ca_certificates@1", id: "corp-a", platforms: ["windows"], value: {} };
  const made = { type: "android.ca_certificate@1", id: "shared-ca-corp-a-0123456789abcdef", platforms: ["android"], value: {} };
  const own = { ...made, id: "labca" };

  it("reads the settings made for phones as the Android tick", () => {
    expect(editable([ca, made, own])).toEqual([{ ...ca, platforms: ["windows", "android"] }, own]);
    expect(editable([ca, own])).toEqual([ca, own]);
    // For Android alone the desktop part isn't signed: made again from the certificates.
    const phone = (x: string, hash: string) => ({ ...made, id: `shared-ca-corp-a-${hash.repeat(16)}`, value: { GUID: "g", Type: "Authority", X509: x } });
    const other = { ...ca, id: "corp" };
    expect(editable([other, phone("AA", "a"), phone("BB", "b")])).toEqual([
      other,
      { ...ca, platforms: ["android"], value: { certificates: [{ name: "", x509: "AA", store: "root" }, { name: "", x509: "BB", store: "root" }] } },
    ]);
    const once = editable([ca, made]);
    expect(editable(once)).toEqual(once);
  });

  it("offers Android without ticking it", () => {
    const sch = { "x-platforms": ["windows", "linux"], "x-optional-platforms": ["android"] };
    expect(defaultPlatforms(sch)).toEqual(["windows", "linux"]);
    expect(settingPlatforms({ ...ca, platforms: undefined }, sch)).toEqual(["windows", "linux"]);
    expect(possiblePlatforms(sch)).toEqual(["windows", "linux", "android"]);
  });
});
