// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { JsonSchema } from "./api";
import { androidApps, isPickSource, once, timeZones, WINDOWS_TIME_ZONES, zoneOffset } from "./knownPicker";
import { choiceOf, listPlace, matching, MultiPicker, Picker, typedValues, withValues, type Choice } from "./picker";

const groups: Choice[] = [
  { value: "Pilot", label: "Pilot", same: ["11111111-1111-1111-1111-111111111111"] },
  { value: "Büro Köln", label: "Büro Köln", detail: "12 devices" },
  { value: "Sales pilots", label: "Sales pilots" },
];
const none = () => undefined;

describe("searching a list", () => {
  it("finds every word typed, ignoring case and accents, names that start with it first", () => {
    expect(matching(groups, "pilot").map((c) => c.value)).toEqual(["Pilot", "Sales pilots"]);
    expect(matching([...groups].reverse(), "pilot").map((c) => c.value)).toEqual(["Pilot", "Sales pilots"]);
    expect(matching(groups, "koln 12").map((c) => c.value)).toEqual(["Büro Köln"]);
    expect(matching(groups, " ")).toEqual(groups);
    expect(matching(groups, "nobody")).toEqual([]);
  });
  it("splits typed and pasted text at commas, but keeps a listed name that has one", () => {
    const apps = [{ value: "Tool, the big one", label: "Tool, the big one" }];
    expect(typedValues("a, b\nc,,", apps)).toEqual(["a", "b", "c"]);
    expect(typedValues("tool, the big one", apps)).toEqual(["Tool, the big one"]);
    expect(withValues(["a"], ["b", "a", "b"])).toEqual(["a", "b"]);
  });
});

describe("where the list opens", () => {
  const field = (top: number, left = 100, width = 300) => ({ left, top, bottom: top + 34, width });
  it("opens below, above when there is more room there, and never wider than the window", () => {
    expect(listPlace(field(100), 1280, 860)).toMatchObject({ top: "134px", bottom: "auto", left: "100px", width: "300px", maxHeight: "340px" });
    expect(listPlace(field(800), 1280, 860)).toMatchObject({ top: "auto", bottom: "60px", maxHeight: "340px" });
    expect(listPlace(field(100, 300, 80), 390, 844)).toMatchObject({ left: "142px", width: "240px" });
    expect(listPlace(field(100, 0, 600), 390, 844)).toMatchObject({ left: "8px", width: "374px" });
  });
});

describe("values saved before", () => {
  const html = (value: string, more: object = {}) => renderToStaticMarkup(<Picker choices={groups} none="None" value={value} onChange={none} {...more} />);
  it("shows a group saved by its ID under its name", () => {
    expect(choiceOf(groups, "11111111-1111-1111-1111-111111111111")?.label).toBe("Pilot");
    expect(html("11111111-1111-1111-1111-111111111111")).toContain('value="Pilot"');
  });
  it("keeps a value that is gone and says so, except where any text will do", () => {
    expect(html("Old group")).toContain('value="Old group"');
    expect(html("Old group")).toContain("isn&#x27;t there any more");
    expect(html("Old group", { other: true })).not.toContain("there any more");
    expect(html("Old group", { choices: null })).not.toContain("there any more");
    expect(html("")).not.toContain("there any more");
  });
  it("lists every picked value of a multi-select in its order", () => {
    const out = renderToStaticMarkup(<MultiPicker choices={groups} value={["Sales pilots", "Pilot", "Old group"]} onChange={none} />);
    expect(out.indexOf("Sales pilots")).toBeLessThan(out.indexOf("Remove Pilot"));
    expect(out).toContain("chip-gone");
    expect(renderToStaticMarkup(<MultiPicker choices={groups} other value={["Old group"]} onChange={none} />)).not.toContain("chip-gone");
  });
});

describe("what a field can pick from", () => {
  it("knows every source the setting schemas name, on text or a list of text", () => {
    const dir = join(__dirname, "..", "..", "schema", "settings");
    const found: string[] = [];
    const walk = (s: JsonSchema) => {
      if (s["x-pick"]) {
        found.push(s["x-pick"]);
        expect(isPickSource(s["x-pick"]), s["x-pick"]).toBe(true);
        expect(s.type === "string" || (s.type === "array" && s.items?.type === "string")).toBe(true);
      }
      Object.values(s.properties ?? {}).forEach(walk);
      if (s.items) walk(s.items);
    };
    for (const f of readdirSync(dir).filter((f) => f.endsWith(".schema.json"))) walk(JSON.parse(readFileSync(join(dir, f), "utf8")) as JsonSchema);
    expect(found.length).toBeGreaterThanOrEqual(7);
  });
  it("offers time zones with their offset, and accepts older names of one", () => {
    expect(timeZones().map((z) => z.value)).toContain("UTC");
    expect(timeZones().length).toBeGreaterThan(300);
    expect(zoneOffset("Asia/Singapore")).toBe("GMT+8");
    expect(zoneOffset("Asia/Calcutta")).toBe(zoneOffset("Asia/Kolkata"));
    expect(zoneOffset("Mars/Olympus")).toBeNull();
    expect(WINDOWS_TIME_ZONES).toContain("W. Europe Standard Time");
    // The schema's own check: letters, digits, spaces and ().+-
    expect(WINDOWS_TIME_ZONES.filter((z) => !/^[A-Za-z0-9 ().+-]{1,64}$/.test(z))).toEqual([]);
    expect(once(WINDOWS_TIME_ZONES.map((v) => ({ value: v, label: v }))).length).toBe(WINDOWS_TIME_ZONES.length);
  });
  it("lists Android apps by package once, the catalog's name first", () => {
    const list = androidApps(
      [
        { platform: "android", name: "Fennec", identifier: "feed:11111111-1111-1111-1111-111111111111:org.mozilla.fennec_fdroid" },
        { platform: "windows", name: "7-Zip", identifier: "7zip" },
      ],
      [
        { app_key: "org.mozilla.fennec_fdroid", name: "Fennec F-Droid", devices: 3 },
        { app_key: "com.example.scan", name: "Scan", devices: 1 },
      ],
    );
    expect(list.map((c) => [c.value, c.label, c.detail])).toEqual([
      ["org.mozilla.fennec_fdroid", "Fennec", "org.mozilla.fennec_fdroid · 3 devices"],
      ["com.example.scan", "Scan", "com.example.scan · 1 device"],
    ]);
  });
});
