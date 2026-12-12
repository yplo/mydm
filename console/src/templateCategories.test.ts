// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { inCategory, templateCategories, templateCategoryLabel } from "./templateCategories";

const list = [
  { id: "a", category: "office" },
  { id: "b", category: "games" },
  { id: "c", category: "office" },
];

describe("application template categories", () => {
  it("counts each category once, sorted by its name", () => {
    expect(templateCategories(list)).toEqual([
      { id: "games", label: "Games", count: 1 },
      { id: "office", label: "Office", count: 2 },
    ]);
  });
  it("filters by category, empty for all", () => {
    expect(inCategory(list, "office").map((x) => x.id)).toEqual(["a", "c"]);
    expect(inCategory(list, "")).toHaveLength(3);
    expect(inCategory(list, "science")).toHaveLength(0);
  });
  it("names every category a shipped template uses", () => {
    const dir = new URL("../../schema/app-templates/", import.meta.url);
    const ids = readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => (JSON.parse(readFileSync(new URL(f, dir), "utf8")) as { category: string }).category);
    expect(ids.length).toBeGreaterThan(0);
    for (const id of ids) expect(templateCategoryLabel(id), id).not.toBe(id);
  });
});
