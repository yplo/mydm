// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Package categories (owner, 4 Dec 2026: category filters on the app lists): names, and the filter
// the Package browser, the Apps catalog and App Store requests share.
import { t } from "./i18n";

/** Names of the package categories the server derives from a package's section and tags
 * (`mdm_core::store_icons::kind_for_package`); "none" is a package that fits none. */
export function categoryLabel(kind: string): string {
  switch (kind) {
    case "office": return t("Office");
    case "development": return t("Development");
    case "graphics": return t("Graphics");
    case "media": return t("Audio and video");
    case "internet": return t("Internet");
    case "communication": return t("Communication");
    case "security": return t("Security");
    case "utilities": return t("Utilities");
    case "education": return t("Education");
    case "games": return t("Games");
    case "science": return t("Science");
    case "ai": return t("AI and machine learning");
    case "business": return t("Business");
    case "health": return t("Health");
    case "travel": return t("Travel");
    case "shopping": return t("Shopping");
    case "weather": return t("Weather");
    case "sports": return t("Sports");
    case "books": return t("Books and documentation");
    case "file_transfer": return t("File transfer");
    case "cloud_storage": return t("Cloud storage");
    case "remote_control": return t("Remote control");
    case "none": return t("Other");
    default: return kind;
  }
}

/** The categories a list's rows fall in, with counts, sorted by name; rows without one count as "none" (Other, last). */
export function categoryCounts<T>(
  rows: T[],
  categoryOf: (r: T) => string | null | undefined,
  label: (category: string) => string = categoryLabel,
): { category: string; label: string; count: number }[] {
  const n = new Map<string, number>();
  for (const r of rows) {
    const c = categoryOf(r) || "none";
    n.set(c, (n.get(c) ?? 0) + 1);
  }
  return [...n.entries()]
    .map(([category, count]) => ({ category, label: category === "none" ? categoryLabel("none") : label(category), count }))
    .sort((a, b) => (a.category === "none" ? 1 : 0) - (b.category === "none" ? 1 : 0) || a.label.localeCompare(b.label));
}

/** The rows of one category ("" = all, "none" = rows without a category). */
export function ofCategory<T>(rows: T[], category: string, categoryOf: (r: T) => string | null | undefined): T[] {
  return rows.filter((r) => !category || (categoryOf(r) || "none") === category);
}

/** A catalog app's own category (free text: filled from the feed's index, or written by an admin)
 * as a filter key: trimmed and lower case, so "Office" and "office " are one category. */
export function appCategoryKey(category: string | null | undefined): string {
  return (category ?? "").trim().toLowerCase();
}

/** The name shown for an app category key: the translated name when it is one of the package
 * categories (`office`, `media`, `ai`, …), else the first spelling seen in `rows`. */
export function appCategoryLabel<T>(rows: T[], categoryOf: (r: T) => string | null | undefined): (key: string) => string {
  const first = new Map<string, string>();
  for (const r of rows) {
    const c = (categoryOf(r) ?? "").trim();
    if (c && !first.has(c.toLowerCase())) first.set(c.toLowerCase(), c);
  }
  return (key) => {
    const known = categoryLabel(key);
    return known !== key ? known : (first.get(key) ?? key);
  };
}
