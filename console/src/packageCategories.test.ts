// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { appCategoryKey, appCategoryLabel, categoryCounts, categoryLabel, ofCategory } from "./packageCategories";

const rows = [
  { n: "htop", category: "utilities" },
  { n: "gimp", category: "graphics" },
  { n: "x", category: null },
  { n: "y" },
  { n: "inkscape", category: "graphics" },
];
const of = (r: { category?: string | null }) => r.category;

describe("package categories", () => {
  it("counts rows per category, named and sorted, with Other last", () => {
    expect(categoryCounts(rows, of)).toEqual([
      { category: "graphics", label: "Graphics", count: 2 },
      { category: "utilities", label: "Utilities", count: 1 },
      { category: "none", label: "Other", count: 2 },
    ]);
  });
  it("filters by category; none picks the rows without one", () => {
    expect(ofCategory(rows, "graphics", of).map((r) => r.n)).toEqual(["gimp", "inkscape"]);
    expect(ofCategory(rows, "none", of).map((r) => r.n)).toEqual(["x", "y"]);
    expect(ofCategory(rows, "", of)).toHaveLength(5);
  });
  it("keeps an unknown category as it is", () => {
    expect(categoryLabel("robots")).toBe("robots");
  });
  it("groups catalog apps by their own category, whatever its case", () => {
    const apps = [
      { n: "a", category: "Office" },
      { n: "b", category: "office " },
      { n: "c", category: "IT and administration" },
      { n: "d", category: "AI" },
      { n: "e", category: "" },
    ];
    const key = (a: { category: string }) => appCategoryKey(a.category);
    const counts = categoryCounts(apps, key, appCategoryLabel(apps, (a) => a.category));
    expect(counts).toEqual([
      { category: "ai", label: "AI and machine learning", count: 1 },
      { category: "it and administration", label: "IT and administration", count: 1 },
      { category: "office", label: "Office", count: 2 },
      { category: "none", label: "Other", count: 1 },
    ]);
    expect(ofCategory(apps, "office", key).map((a) => a.n)).toEqual(["a", "b"]);
  });
});
