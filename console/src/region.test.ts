// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { regionFromLanguages } from "./region";

const offered = ["AU", "CA", "CN", "DE", "FR", "GB", "HK", "ID", "IE", "JP", "KR", "MY", "SE", "SG", "TW", "US"];

describe("regionFromLanguages", () => {
  it("takes a tag's own region first", () => {
    expect(regionFromLanguages(["en-SG", "en-US"], offered)).toBe("SG");
    expect(regionFromLanguages(["zh-Hant-TW"], offered)).toBe("TW");
    expect(regionFromLanguages(["en_gb"], offered)).toBe("GB");
  });
  it("prefers any explicit region over a likely one", () => {
    expect(regionFromLanguages(["ja", "en-AU"], offered)).toBe("AU");
  });
  it("falls back to the language's likely region", () => {
    expect(regionFromLanguages(["ja"], offered)).toBe("JP");
    expect(regionFromLanguages(["de"], offered)).toBe("DE");
    expect(regionFromLanguages(["ko"], offered)).toBe("KR");
  });
  it("finds nothing outside the offered regions", () => {
    expect(regionFromLanguages(["pt-BR"], offered)).toBe("");
    expect(regionFromLanguages(["pt"], offered)).toBe("");
    expect(regionFromLanguages([], offered)).toBe("");
    expect(regionFromLanguages(["not a tag!"], offered)).toBe("");
  });
});
