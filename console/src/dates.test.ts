// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Dates and numbers follow the console's language. Without a language the browser's own decides, and
// one page then shows two formats: use fmtDateTime, fmtDate, fmtTime and fmtNumber (i18n.ts).
import { afterEach, describe, expect, it } from "vitest";
import { fmtDate, fmtTime, setLocaleForTest } from "./i18n";

const files = import.meta.glob<string>("./*.{ts,tsx}", { query: "?raw", import: "default", eager: true });
const BARE = /\.toLocale(?:Date|Time)?String\(\s*(?:\)|undefined|\[\s*\])|\bIntl\.\w+\(\s*(?:\)(?!\.resolvedOptions)|undefined|\[\s*\])/g;

afterEach(() => setLocaleForTest("en"));

describe("dates and numbers", () => {
  it("name the console's language", () => {
    const bare = Object.entries(files)
      .filter(([f]) => !f.includes(".test."))
      .flatMap(([f, text]) => [...text.matchAll(BARE)].map((m) => `${f}:${text.slice(0, m.index).split("\n").length} ${m[0]}`));
    expect(bare).toEqual([]);
  });

  it("change with it", () => {
    const at = new Date(2026, 11, 5, 15, 4, 5);
    setLocaleForTest("de");
    expect([fmtDate(at), fmtTime(at)]).toEqual(["5.12.2026", "15:04:05"]);
    setLocaleForTest("en-GB");
    expect(fmtDate(at)).toBe("05/12/2026");
  });
});
