// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The category filter of the application templates (owner, 4 Dec 2026: category filters on the app
// lists). Ids are the templates' `category` (schema/app-templates/*.json); the names match the store
// categories the server gives their apps (`app_templates::store_category`).
import { t } from "./i18n";

export function templateCategoryLabel(id: string): string {
  switch (id) {
    case "office": return t("Office");
    case "development": return t("Development");
    case "graphics": return t("Graphics");
    case "media": return t("Audio and video");
    case "engineering": return t("Engineering");
    case "it_admin": return t("IT and administration");
    case "science": return t("Science");
    case "games": return t("Games");
    case "entertainment": return t("Entertainment");
    case "ai": return t("AI and machine learning");
    case "runtimes": return t("Runtimes");
    case "containers": return t("Containers and build hosts");
    case "other": return t("Other");
    default: return id;
  }
}

/** The categories the templates use, with how many templates each has, sorted by name. */
export function templateCategories<T extends { category: string }>(list: T[], label = templateCategoryLabel): { id: string; label: string; count: number }[] {
  const n = new Map<string, number>();
  for (const x of list) n.set(x.category, (n.get(x.category) ?? 0) + 1);
  return [...n.entries()].map(([id, count]) => ({ id, label: label(id), count })).sort((a, b) => a.label.localeCompare(b.label));
}

/** The templates of one category ("" = all). */
export function inCategory<T extends { category: string }>(list: T[], category: string): T[] {
  return list.filter((x) => !category || x.category === category);
}
