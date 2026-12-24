// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Adding a setting to a policy: the setting types by category (the schemas' x-category) on the left, the
// chosen category's types with what they do on the right, and a search over all of them.
import { useState } from "react";
import { Plus, Search, X } from "lucide-react";
import type { SettingType } from "./api";
import { CategoryIcon } from "./pages";
import { PlatformIcon, platformLabel } from "./ui";
import { possiblePlatforms } from "./settingPlatforms";
import { t, tn } from "./i18n";

export const OTHER = "Other"; // i18n-ignore: category from the schema

/** Types by category, both in alphabetical order, narrowed to a platform and to a search over title,
 * type, description and category. */
export function typesByCategory(items: SettingType[], q = "", platform = ""): [string, SettingType[]][] {
  const s = q.trim().toLowerCase();
  const out = new Map<string, SettingType[]>();
  for (const x of items) {
    // Another type does its work now; settings that use it stay as they are.
    if (x.schema["x-replaced-by"]) continue;
    const cat = x.schema["x-category"] ?? OTHER;
    const on = possiblePlatforms(x.schema);
    if (platform && !on.includes(platform)) continue;
    if (s && ![x.schema.title, x.type, x.schema.description, cat].some((v) => v?.toLowerCase().includes(s))) continue;
    out.set(cat, [...(out.get(cat) ?? []), x]);
  }
  const name = (x: SettingType) => x.schema.title ?? x.type;
  return [...out].sort(([a], [b]) => a.localeCompare(b)).map(([c, list]) => [c, list.sort((a, b) => name(a).localeCompare(name(b)))]);
}

export function SettingPicker({ items, unsupported, onPick, onClose }: { items: SettingType[]; unsupported: (type: string) => number; onPick: (x: SettingType) => void; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [platform, setPlatform] = useState("");
  const [cat, setCat] = useState("");
  const groups = typesByCategory(items, q, platform);
  // A search looks everywhere; a chosen category it doesn't find anything in is left.
  const open = groups.some(([c]) => c === cat) ? cat : "";
  const platforms = [...new Set(items.flatMap((x) => (x.schema["x-platforms"] ? possiblePlatforms(x.schema) : [])))].sort();
  const total = groups.reduce((n, [, l]) => n + l.length, 0);
  return (
    <div className="setting-picker" role="group" aria-label={t("Add a setting")}>
      <div className="row filters">
        <div className="searchbox">
          <Search size={16} aria-hidden="true" />
          <input className="search" autoFocus aria-label={t("Find a setting")} placeholder={t("Find a setting")} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <select aria-label={t("Platform")} value={platform} onChange={(e) => setPlatform(e.target.value)}>
          <option value="">{t("All platforms")}</option>
          {platforms.map((p) => (
            <option key={p} value={p}>
              {platformLabel(p)}
            </option>
          ))}
        </select>
        <button type="button" onClick={onClose}>
          <X aria-hidden="true" />
          {t("Close")}
        </button>
      </div>
      <div className="setting-picker-body">
        <div className="setting-picker-cats">
          <button type="button" className={open === "" ? "nav-link active" : "nav-link"} aria-pressed={open === ""} onClick={() => setCat("")}>
            {t("All categories")} <small>{total}</small>
          </button>
          {groups.map(([c, list]) => (
            <button key={c} type="button" className={open === c ? "nav-link active" : "nav-link"} aria-pressed={open === c} onClick={() => setCat(c)}>
              <CategoryIcon category={c} />
              {c} <small>{list.length}</small>
            </button>
          ))}
        </div>
        <div className="setting-picker-types">
          {groups
            .filter(([c]) => !open || c === open)
            .map(([c, list]) => (
              <div key={c}>
                <div className="nav-title">{c}</div>
                {list.map((x) => {
                  const n = unsupported(x.type);
                  return (
                    <button key={x.type} type="button" className="setting-picker-type" onClick={() => onPick(x)}>
                      <Plus size={16} aria-hidden="true" />
                      <span>
                        <strong>{x.schema.title ?? x.type}</strong> <span className="mono muted small-text">{x.type}</span>
                        {" "}
                        <span className="nav-platforms">
                          {x.schema["x-platforms"] && possiblePlatforms(x.schema).map((p) => (
                            <PlatformIcon key={p} platform={p} size={11} />
                          ))}
                        </span>
                        {x.schema.description && <span className="muted small-text setting-picker-text">{x.schema.description}</span>}
                        {n > 0 && <span className="small bad">{tn(n, "one device can't run it", "{n} devices can't run it")}</span>}
                      </span>
                    </button>
                  );
                })}
              </div>
            ))}
          {total === 0 && <p className="muted">{t("No setting matches.")}</p>}
        </div>
      </div>
    </div>
  );
}
