// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import type { Setting } from "./api";
import { canonical, defaultChoices, diffSettings, effectiveChoice, flatten, formatRef, mergeSettings, parseRef, summarize } from "./policyMerge";

const pw = (min: number, extra: object = {}): Setting => ({ type: "desktop.password@1", id: "default", value: { min_length: min, complexity: "high", ...extra } });
const lock = (mins: number): Setting => ({ type: "desktop.screen_lock@1", value: { timeout_minutes: mins } });
const fw: Setting = { type: "desktop.firewall@1", id: "default", platforms: ["windows"], value: { enabled: true, rules: [{ name: "a", port: 80 }] } };
const wifi = (id: string, ssid: string): Setting => ({ type: "desktop.network@1", id, value: { ssid } });

describe("diffSettings", () => {
  const left = [pw(12), lock(10), fw, wifi("office", "Office")];
  const right = [lock(10), pw(14), wifi("lab", "Lab"), { ...fw, platforms: ["windows", "linux"] }];
  const rows = diffSettings(left, right);

  it("matches settings by type and id, in the left's order then the right's", () => {
    expect(rows.map((r) => `${r.type}#${r.id}`)).toEqual(["desktop.password@1#default", "desktop.screen_lock@1#default", "desktop.firewall@1#default", "desktop.network@1#office", "desktop.network@1#lab"]);
    expect(rows.map((r) => r.status)).toEqual(["different", "same", "different", "left_only", "right_only"]);
    expect(summarize(rows)).toEqual({ same: 1, different: 2, left_only: 1, right_only: 1 });
  });

  it("treats a missing id as default and ignores key order", () => {
    const r = diffSettings([{ type: "x@1", value: { a: 1, b: 2 } }], [{ type: "x@1", id: "default", value: { b: 2, a: 1 } }]);
    expect(r).toHaveLength(1);
    expect(r[0].status).toBe("same");
  });

  it("lists the fields that differ, platforms included", () => {
    const changed = rows[0].fields.filter((f) => !f.same);
    expect(changed).toEqual([{ path: "value.min_length", left: "12", right: "14", same: false }]);
    expect(rows[2].fields.find((f) => f.path === "platforms")).toMatchObject({ left: "windows", right: "linux, windows", same: false });
  });

  it("keeps a repeated type and id instead of dropping it", () => {
    const r = diffSettings([pw(1), pw(2)], [pw(1)]);
    expect(r.map((x) => x.status)).toEqual(["same", "left_only"]);
  });
});

describe("merge choices", () => {
  const rows = diffSettings([pw(12), lock(10), wifi("office", "Office")], [pw(14), lock(10), wifi("lab", "Lab")]);

  it("defaults to everything from both sides, the left winning", () => {
    const m = mergeSettings(rows, defaultChoices(rows));
    expect(m.map((s) => s.id ?? "default")).toEqual(["default", "default", "office", "lab"]);
    expect((m[0].value as { min_length: number }).min_length).toBe(12);
  });

  it("takes the right side, leaves out and follows presets", () => {
    const c = defaultChoices(rows);
    c[rows[0].key] = "right";
    c[rows[2].key] = "omit";
    const m = mergeSettings(rows, c);
    expect((m[0].value as { min_length: number }).min_length).toBe(14);
    expect(m.map((s) => s.id ?? "default")).toEqual(["default", "default", "lab"]);
    expect(mergeSettings(rows, defaultChoices(rows, "common"))).toHaveLength(1);
    expect(mergeSettings(rows, defaultChoices(rows, "left")).map((s) => s.id ?? "default")).toEqual(["default", "default", "office"]);
    expect((mergeSettings(rows, defaultChoices(rows, "union_right"))[0].value as { min_length: number }).min_length).toBe(14);
  });

  it("never takes a side that lacks the setting", () => {
    expect(effectiveChoice(rows[3], "left")).toBe("omit");
    expect(effectiveChoice(rows[2], "right")).toBe("omit");
  });

  it("copies settings, so editing the result leaves the sources alone", () => {
    const m = mergeSettings(rows, defaultChoices(rows));
    (m[0].value as { min_length: number }).min_length = 99;
    expect((rows[0].left!.value as { min_length: number }).min_length).toBe(12);
  });
});

describe("helpers", () => {
  it("flattens values to leaf paths, scalar lists as one field", () => {
    expect([...flatten({ a: { b: 1 }, list: ["x", "y"], objs: [{ n: 1 }], empty: {} })]).toEqual([
      ["a.b", "1"],
      ["list", "x, y"],
      ["objs[0].n", "1"],
      ["empty", "{}"],
    ]);
  });

  it("writes canonical JSON", () => {
    expect(canonical({ b: [2, { d: 1, c: 0 }], a: "x" })).toBe('{"a":"x","b":[2,{"c":0,"d":1}]}');
  });

  it("reads and writes the sides in the address", () => {
    expect(parseRef("p.0b7c-11.3")).toEqual({ kind: "policy", id: "0b7c-11", version: 3 });
    expect(parseRef("p.0b7c-11")).toEqual({ kind: "policy", id: "0b7c-11", version: undefined });
    expect(parseRef("t.linux-cis-l1")).toEqual({ kind: "template", id: "linux-cis-l1" });
    expect(parseRef("-")).toBeNull();
    expect(parseRef("x.y")).toBeNull();
    expect(formatRef({ kind: "policy", id: "a", version: 2 })).toBe("p.a.2");
    expect(formatRef(null)).toBe("-");
  });
});
