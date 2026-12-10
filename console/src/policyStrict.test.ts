// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { JsonSchema, PolicyTemplate, Setting } from "./api";
import { defaultChoices, mergeSettings } from "./policyMerge";
import { checksOf, pickKey, type Picks, strictMerge, strictRows, uniqueIds } from "./policyStrict";

const root = new URL("../../schema/", import.meta.url);
const json = (p: string) => JSON.parse(readFileSync(new URL(p, root), "utf8"));
const schemas = new Map<string, JsonSchema>(readdirSync(new URL("settings/", root)).map((f) => [f.replace(".schema.json", ""), json(`settings/${f}`)]));
const schemaFor = (t: string) => schemas.get(t);
const template = (id: string): PolicyTemplate => json(`templates/${id}.json`);

function merge(left: Setting[], right: Setting[], picks: Picks = {}) {
  const rows = strictRows(left, right, schemaFor);
  const checks = checksOf(left, right);
  const strict = (row: (typeof rows)[number]) => strictMerge(row, schemaFor(row.type), checks, picks);
  const settings = uniqueIds(mergeSettings(rows, defaultChoices(rows, "strict"), (r) => strict(r).setting));
  const fields = rows.filter((r) => r.status === "different").flatMap((r) => strict(r).fields.map((f) => ({ ...f, row: r.key })));
  return { rows, settings, fields, ask: fields.filter((f) => f.from === "ask") };
}

const pw = (value: object, extra: Partial<Setting> = {}): Setting => ({ type: "desktop.password@1", id: "a", platforms: ["linux"], value, ...extra });
const sec = (value: object, id = "s"): Setting => ({ type: "windows.security_policy@1", id, value });
const gp = (data: unknown, id: string, extra: object = {}): Setting => ({ type: "windows.group_policy@1", id, value: { values: [{ key: "Software\\X", name: "V", type: "dword", data }], ...extra } });
const profile = (expectation: object, id = "p", key = "Software\\X"): Setting => ({
  type: "desktop.compliance_profile@1",
  id,
  platforms: ["windows"],
  value: { profile: { rules: [{ id: "r", check: { type: "registry", hive: "HKLM", key, value_name: "V", expect: expectation } }] } },
});

describe("stricter wins", () => {
  it("takes the stricter value of each field, across setting IDs", () => {
    const m = merge([pw({ min_length: 14, history: 24, max_age_days: 365 })], [pw({ min_length: 12, history: 4, max_age_days: 90, lockout_minutes: 30 }, { id: "b" })]);
    expect(m.rows).toHaveLength(1);
    expect(m.rows[0]).toMatchObject({ id: "a", rightId: "b" });
    expect(m.settings).toEqual([pw({ min_length: 14, history: 24, max_age_days: 90, lockout_minutes: 30 })]);
    expect(m.ask).toEqual([]);
  });

  it("gives the same values whichever side is left", () => {
    const a = pw({ min_length: 14, max_age_days: 0, lockout_threshold: 5, complexity: false });
    const b = pw({ min_length: 8, max_age_days: 90, lockout_threshold: 0, complexity: true });
    expect(merge([a], [b]).settings[0].value).toEqual({ min_length: 14, max_age_days: 90, lockout_threshold: 5, complexity: true });
    expect(merge([b], [a]).settings[0].value).toEqual(merge([a], [b]).settings[0].value);
  });

  it("knows values that mean never and until unlocked", () => {
    const m = merge([sec({ account: { MaximumPasswordAge: -1, LockoutDuration: -1, LockoutBadCount: 0 } })], [sec({ account: { MaximumPasswordAge: 365, LockoutDuration: 15, LockoutBadCount: 10 } })]);
    expect(m.settings[0].value).toEqual({ account: { MaximumPasswordAge: 365, LockoutDuration: -1, LockoutBadCount: 10 } });
  });

  it("uses a left-out field's default", () => {
    const m = merge([{ type: "mdm.disk_encryption@1", value: { drives: "fixed" } }], [{ type: "mdm.disk_encryption@1", value: { method: "xts_aes128" } }]);
    expect(m.settings[0].value).toMatchObject({ drives: "fixed", method: "xts_aes256" });
  });

  it("gives a right to fewer accounts and a deny right to more", () => {
    const right = (r: string, ...principals: string[]) => ({ right: r, principals });
    const m = merge(
      [sec({ user_rights: [right("SeNetworkLogonRight", "S-1-5-32-544", "S-1-5-11"), right("SeDenyNetworkLogonRight", "S-1-5-32-546"), right("SeBackupPrivilege", "S-1-5-32-544"), right("SeDebugPrivilege")] })],
      [sec({ user_rights: [right("SeNetworkLogonRight", "*S-1-5-32-544"), right("SeDenyNetworkLogonRight", "S-1-5-113"), right("SeBackupPrivilege", "S-1-5-32-551"), right("SeDebugPrivilege", "S-1-5-32-544")] })],
    );
    expect((m.settings[0].value as { user_rights: unknown }).user_rights).toEqual([
      right("SeNetworkLogonRight", "*S-1-5-32-544"),
      right("SeDenyNetworkLogonRight", "S-1-5-32-546", "S-1-5-113"),
      right("SeBackupPrivilege", "S-1-5-32-544"),
      right("SeDebugPrivilege"),
    ]);
    expect(m.ask.map((f) => f.path)).toEqual(["value.user_rights[SeBackupPrivilege]"]);
  });

  it("audits what either side audits", () => {
    const m = merge([sec({ audit: [{ subcategory: "g1", audit: "success" }] })], [sec({ audit: [{ subcategory: "{G1}", audit: "failure" }, { subcategory: "g2", audit: "none" }] })]);
    expect((m.settings[0].value as { audit: unknown }).audit).toEqual([{ subcategory: "g1", audit: "success_and_failure" }, { subcategory: "g2", audit: "none" }]);
  });

  it("decides registry values by the checks of both sides, and asks without them", () => {
    const value = (m: ReturnType<typeof merge>) => (m.settings.find((s) => s.type === "windows.group_policy@1")!.value as { values: { data: unknown }[] }).values[0].data;
    const byDirection = merge([gp(900, "a"), profile({ op: "at_most", value: 900 })], [gp(600, "b"), profile({ op: "at_most", value: 600 }, "q")]);
    expect([value(byDirection), byDirection.ask.length]).toEqual([600, 0]);
    const onlyOneMeetsBoth = merge([gp(1, "a"), profile({ op: "one_of", values: [1, 2] })], [gp(2, "b"), profile({ op: "equals", value: 2 }, "q")]);
    expect([value(onlyOneMeetsBoth), onlyOneMeetsBoth.ask.length]).toEqual([2, 0]);
    for (const m of [
      merge([gp(1, "a")], [gp(2, "b")]),
      // Only one side asks for an exact value: that doesn't make it stricter.
      merge([gp(1, "a"), profile({ op: "equals", value: 1 })], [gp(2, "b")]),
      merge([gp(1, "a"), profile({ op: "equals", value: 1 })], [gp(2, "b"), profile({ op: "equals", value: 2 }, "q")]),
    ])
      expect([value(m), m.ask.length]).toEqual([1, 1]);
  });

  it("uses the person's choice where neither is stricter", () => {
    const [l, r] = [[gp(1, "a")], [gp(2, "b")]];
    const { ask } = merge(l, r);
    const m = merge(l, r, { [pickKey(ask[0].row, ask[0].path)]: "right" });
    expect(m.settings[0].value).toMatchObject({ values: [{ data: 2 }] });
  });

  it("never mixes platforms, computer and user policy, or different services", () => {
    const linux = pw({ min_length: 8 });
    const windows = pw({ min_length: 14 }, { platforms: ["windows"] });
    expect(merge([linux], [windows]).settings).toEqual([linux, { ...windows, id: "a-2" }]);
    expect(merge([gp(1, "a")], [gp(2, "b", { scope: "users" })]).settings).toHaveLength(2);
    const svc = (name: string, startup: string, id: string): Setting => ({ type: "windows.service@1", id, value: { name, startup } });
    expect(merge([svc("A", "manual", "x")], [svc("a", "disabled", "y"), svc("B", "manual", "z")]).settings).toEqual([svc("A", "disabled", "x"), svc("B", "manual", "z")]);
  });

  it("asks for the whole setting where a type can't be mixed", () => {
    const net = (ssid: string): Setting => ({ type: "desktop.network@1", id: "n", value: { ssid } });
    const m = merge([net("a")], [net("b")]);
    expect(m.ask.map((f) => f.path)).toEqual([""]);
    expect(m.settings).toEqual([net("a")]);
    expect(merge([net("a")], [net("b")], { [pickKey(m.rows[0].key, "")]: "right" }).settings).toEqual([net("b")]);
  });

  it("asks about firewall rules, which may open ports", () => {
    const fw = (v: object): Setting => ({ type: "desktop.firewall@1", id: "f", value: v });
    const m = merge([fw({ default_inbound: "block" })], [fw({ default_inbound: "allow", rules: [{ name: "x" }] })]);
    expect(m.settings[0].value).toEqual({ default_inbound: "block" });
    expect(m.ask.map((f) => f.path)).toEqual(["value.rules"]);
  });
});

describe("the bundled templates", () => {
  const value = (s: Setting[], type: string) => s.find((x) => x.type === type)!.value as Record<string, Record<string, unknown>>;

  it("CIS and PCI DSS for Windows 11 merge into the stricter of both", () => {
    const m = merge(template("cis-windows11-l1").settings, template("pci-dss-4-windows11").settings);
    expect(value(m.settings, "windows.security_policy@1").account).toMatchObject({ MinimumPasswordLength: 14, PasswordHistorySize: 24, MaximumPasswordAge: 90, LockoutBadCount: 5, LockoutDuration: 30 });
    expect(m.settings.filter((s) => s.type === "windows.security_policy@1")).toHaveLength(1);
    expect(m.settings.filter((s) => s.type === "desktop.compliance_profile@1")).toHaveLength(2);
    expect(m.ask).toEqual([]);
  });

  it("CIS and DISA STIG merge into the stricter of both", () => {
    const m = merge(template("cis-windows11-l1").settings, template("stig-windows11").settings);
    expect(value(m.settings, "windows.security_policy@1").account).toMatchObject({ MinimumPasswordLength: 14, PasswordHistorySize: 24, MaximumPasswordAge: 60, LockoutBadCount: 3 });
    expect(m.ask.map((f) => f.path)).toEqual([]);
  });

  it("NIST and PCI DSS for Linux merge without a question", () => {
    for (const p of ["ubuntu-server", "ubuntu-workstation", "rhel9-server", "rhel9-workstation"]) {
      const m = merge(template(`nist-800-53r5-${p}`).settings, template(`pci-dss-4-${p}`).settings);
      expect(m.ask, p).toEqual([]);
      expect(value(m.settings, "desktop.password@1")).toMatchObject({ min_length: 14, max_age_days: 90 });
    }
  });

  it("Android's two kinds of passcode rule can't be compared, so it asks", () => {
    const m = merge(template("nist-800-53r5-android").settings, template("pci-dss-4-android").settings);
    expect(m.ask.map((f) => f.path)).toEqual(["value.passwordQuality"]);
  });

  it("CIS and the Microsoft baseline leave few questions, and nothing twice", () => {
    const m = merge(template("cis-windows11-l1").settings, template("ms-baseline-windows11").settings);
    // The same hardened paths, written with and without a space after the comma.
    expect(m.ask.map((f) => f.path.replace(/.*\\/, ""))).toEqual(["NETLOGON]", "SYSVOL]"]);
    expect(new Set(m.settings.map((s) => `${s.type}#${s.id}`)).size).toBe(m.settings.length);
    expect(m.settings.filter((s) => s.type === "windows.group_policy@1")).toHaveLength(2);
  });
});

it("every x-stricter names an order the merge knows", () => {
  const known = ["higher", "lower", "on", "off", "union", "checks", "user_rights", "audit", "ask"];
  const walk = (s: JsonSchema, at: string) => {
    const order = s["x-stricter"]?.order;
    if (typeof order === "string") expect(known, at).toContain(order);
    if (Array.isArray(order)) for (const v of order.flat()) expect(s.enum, at).toContain(v);
    for (const [k, p] of Object.entries(s.properties ?? {})) walk(p, `${at}.${k}`);
    for (const k of s["x-merge"] ?? []) expect(Object.keys(s.properties ?? {}), at).toContain(k);
    for (const k of s["x-key"] ?? []) expect(Object.keys(s.items?.properties ?? {}), at).toContain(k);
  };
  for (const [t, s] of schemas) walk(s, t);
});
