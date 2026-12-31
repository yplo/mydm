// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { JsonSchema } from "./api";
import { policyChanges } from "./changes";
import { describeExpect } from "./complianceProfile";
import { withNamed } from "./knownPicker";
import { choiceOf, typedValues } from "./picker";
import { isSid, sidChoices, sidName, WELL_KNOWN, withSidNames } from "./sids";

const root = join(__dirname, "..", "..", "schema");

/** A service's SID: S-1-5-80 and the SHA-1 of its upper-case name, as five little-endian numbers. */
function serviceSid(name: string): string {
  const h = createHash("sha1").update(Buffer.from(name.toUpperCase(), "utf16le")).digest();
  return `S-1-5-80-${[0, 4, 8, 12, 16].map((i) => h.readUInt32LE(i)).join("-")}`;
}

describe("names of SIDs", () => {
  it("names the accounts every PC has, with or without the star", () => {
    expect(sidName("*S-1-5-32-544")).toBe("Administrators");
    expect(sidName("S-1-5-32-544")).toBe("Administrators");
    expect(sidName("*s-1-5-19")).toBe("LOCAL SERVICE");
  });
  it("lists each SID and name once, and only values the schema takes", () => {
    expect(new Set(WELL_KNOWN.map(([s]) => s)).size).toBe(WELL_KNOWN.length);
    expect(new Set(WELL_KNOWN.map(([, n]) => n)).size).toBe(WELL_KNOWN.length);
    expect(sidChoices().filter((c) => !isSid(c.value))).toEqual([]);
  });
  it("has the SIDs that Windows works out from the services' names", () => {
    const services = WELL_KNOWN.filter(([s, n]) => n.startsWith("NT SERVICE\\") && s !== "S-1-5-80-0");
    expect(services.length).toBeGreaterThan(0);
    for (const [sid, name] of services) expect(sid, name).toBe(serviceSid(name.replace("NT SERVICE\\", "")));
  });
  it("keeps the SID of an account that belongs to one PC or domain", () => {
    expect(sidName("*S-1-5-21-1-2-3-500")).toBe("Administrator (S-1-5-21-1-2-3-500)");
    expect(sidName("*S-1-5-21-1-2-3-1001")).toBeUndefined();
    expect(sidName("S-1-12-1-1-2-3-500")).toBeUndefined();
    expect(sidName("Administrators")).toBeUndefined();
  });
  it("names every account the built-in templates give a right to", () => {
    const unnamed = new Set<string>();
    for (const f of readdirSync(join(root, "templates")).filter((f) => f.endsWith(".json")))
      for (const [sid] of readFileSync(join(root, "templates", f), "utf8").matchAll(/\*S-1-\d+(-\d+)+/g)) if (!sidName(sid)) unnamed.add(sid);
    expect([...unnamed]).toEqual([]);
  });
  it("replaces SIDs inside a text and leaves the rest", () => {
    expect(withSidNames("expected exactly *S-1-5-32-544, S-1-5-19")).toBe("expected exactly Administrators, LOCAL SERVICE");
    expect(withSidNames("*S-1-5-32-5449 and *S-1-5-21-1-2-3-1001")).toBe("*S-1-5-32-5449 and *S-1-5-21-1-2-3-1001");
    expect(describeExpect({ op: "set_equals", values: ["S-1-5-32-544", "S-1-5-20"] })).toContain("Administrators, NETWORK SERVICE");
  });
});

describe("picking accounts for a user right", () => {
  const all = sidChoices();
  it("finds the same account written either way", () => {
    expect(choiceOf(all, "S-1-5-32-544")?.label).toBe("Administrators");
    expect(typedValues("S-1-5-32-544", all)).toEqual(["*S-1-5-32-544"]);
    expect(typedValues("administrators, S-1-5-19, *S-1-5-21-1-2-3-1001", all)).toEqual(["*S-1-5-32-544", "*S-1-5-19", "*S-1-5-21-1-2-3-1001"]);
  });
  it("names stored accounts that aren't in the list, and adds nothing for one without a name", () => {
    const more = withNamed(all, ["*S-1-5-32-544", "*S-1-5-21-1-2-3-500", "*S-1-5-21-1-2-3-1001"], sidName)!;
    expect(more.length).toBe(all.length + 1);
    expect(choiceOf(more, "*S-1-5-21-1-2-3-500")?.label).toBe("Administrator (S-1-5-21-1-2-3-500)");
    expect(withNamed(null, ["*S-1-5-32-544"], sidName)).toBeNull();
  });
  it("says names in the list of unsaved changes", () => {
    const schema = JSON.parse(readFileSync(join(root, "settings", "windows.security_policy@1.schema.json"), "utf8")) as JsonSchema;
    const setting = (...principals: string[]) => [{ type: "windows.security_policy@1", id: "s", value: { user_rights: [{ right: "SeBackupPrivilege", principals }] } }];
    const [c, ...rest] = policyChanges(setting("*S-1-5-32-544"), setting("*S-1-5-32-544", "*S-1-5-32-551"), () => schema);
    expect(rest).toEqual([]);
    expect([c.from, c.to]).toEqual(["Administrators", "Administrators, Backup Operators"]);
  });
});
