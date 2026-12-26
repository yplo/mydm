// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error plain ESM script without types
import { extractKeys } from "../scripts/i18n-extract.mjs";
import { matchLanguage, pickLanguage, resolveLanguage, setLocaleForTest, t, tn } from "./i18n";

const dir = join("src", "locales");
const catalogs = readdirSync(dir)
  .filter((f) => f.endsWith(".json"))
  .map((f) => [f.replace(/\.json$/, ""), JSON.parse(readFileSync(join(dir, f), "utf8"))] as [string, Record<string, string | string[]>]);
const keys: Map<string, { plural: boolean; other?: string; where: string }> = extractKeys();
const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe("translation catalogs", () => {
  it("finds the console's strings", () => {
    expect(keys.size).toBeGreaterThan(300);
  });

  it("has no English text left outside t() (scripts/i18n-check.mjs)", () => {
    expect(() => execFileSync(process.execPath, ["scripts/i18n-check.mjs"], { encoding: "utf8" })).not.toThrow();
  });

  for (const [tag, cat] of catalogs) {
    const forms = new Intl.PluralRules(tag).resolvedOptions().pluralCategories.length;

    // English variants are overlays holding only what differs from US English.
    it.skipIf(/^en-/.test(tag))(`${tag}: translates every string`, () => {
      const missing = [...keys].filter(([k, info]) => (info.plural ? !(Array.isArray(cat[k]) && (cat[k] as string[]).every(Boolean)) : !cat[k])).map(([k, i]) => `${i.where}: ${k}`);
      expect(missing).toEqual([]);
    });

    it(`${tag}: has no strings the console no longer uses`, () => {
      expect(Object.keys(cat).filter((k) => !keys.has(k))).toEqual([]);
    });

    // JSON.parse keeps the last of two equal keys without a word, so read the file's own lines: a merge
    // that kept both sides of a conflict once left 1,574 keys twice in seven catalogs (25 Dec 2026).
    it(`${tag}: holds each string once`, () => {
      const seen = new Set<string>();
      const twice: string[] = [];
      for (const m of readFileSync(join(dir, `${tag}.json`), "utf8").matchAll(/^ {2}("(?:[^"\\]|\\.)*")\s*:/gm)) {
        const k = JSON.parse(m[1]) as string;
        if (seen.has(k)) twice.push(k);
        seen.add(k);
      }
      expect(twice).toEqual([]);
    });

    it(`${tag}: keeps every {placeholder}`, () => {
      const wrong: string[] = [];
      for (const [k, info] of keys) {
        const v = cat[k];
        if (!v) continue;
        if (info.plural) {
          if (!Array.isArray(v) || v.length !== forms) wrong.push(`${k}: needs ${forms} plural forms`);
          const want = placeholders(info.other ?? k).filter((p) => p !== "n");
          for (const f of Array.isArray(v) ? v : []) if (JSON.stringify(placeholders(f).filter((p) => p !== "n")) !== JSON.stringify(want)) wrong.push(`${k} -> ${f}`);
        } else if (typeof v !== "string" || JSON.stringify(placeholders(v)) !== JSON.stringify(placeholders(k))) {
          wrong.push(`${k} -> ${v}`);
        }
      }
      expect(wrong).toEqual([]);
    });
  }
});

describe("t, tn and the language choice", () => {
  afterEach(() => setLocaleForTest("en"));

  it("shows English text as written, with placeholders filled", () => {
    setLocaleForTest("en");
    expect(t("Uploaded {name}.", { name: "a.msi" })).toBe("Uploaded a.msi.");
    expect(t("A string no catalog has")).toBe("A string no catalog has");
    expect(tn(1, "{n} day", "{n} days")).toBe("1 day");
    expect(tn(3, "{n} day", "{n} days")).toBe("3 days");
  });

  it("translates and picks the right plural form", () => {
    setLocaleForTest("de");
    expect(t("Uploaded {name}.", { name: "a.msi" })).toBe("a.msi hochgeladen.");
    expect(t("A string no catalog has")).toBe("A string no catalog has");
    expect(tn(1, "{n} day", "{n} days")).toBe("1 Tag");
    expect(tn(5, "{n} day", "{n} days")).toBe("5 Tagen");
  });

  it("matches Chinese by script or region and English by region", () => {
    expect(matchLanguage("zh-HK")).toBe("zh-TW");
    expect(matchLanguage("zh-Hant-SG")).toBe("zh-TW");
    expect(matchLanguage("zh-SG")).toBe("zh-CN");
    expect(matchLanguage("zh")).toBe("zh-CN");
    expect(matchLanguage("en-AU")).toBe("en-GB");
    expect(matchLanguage("en-SG")).toBe("en-SG");
    expect(matchLanguage("en-US")).toBe("en");
    expect(matchLanguage("in-ID")).toBe("id");
    expect(matchLanguage("ms-MY")).toBe("ms");
    expect(matchLanguage("fr-FR")).toBe(null);
  });

  it("falls back from en-SG to en-GB to US English, and uses one plural form in Japanese", () => {
    setLocaleForTest("en-SG");
    expect(t("Enrollment")).toBe("Enrolment");
    expect(t("Devices")).toBe("Devices");
    setLocaleForTest("ja");
    expect(tn(1, "{n} day", "{n} days")).toBe("1 日");
    expect(tn(5, "{n} day", "{n} days")).toBe("5 日");
  });

  it("follows the user, then the system language, then the server default", () => {
    expect(pickLanguage(["de-AT", "en"])).toBe("de");
    expect(pickLanguage(["fr-FR"])).toBe("en");
    expect(resolveLanguage("", ["de-DE"], "en")).toBe("de");
    expect(resolveLanguage("", ["fr-FR"], "de")).toBe("de");
    expect(resolveLanguage("en", ["de-DE"], "de")).toBe("en");
    expect(resolveLanguage("xx", ["de-DE"], "en")).toBe("de");
  });
});
