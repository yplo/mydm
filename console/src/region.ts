// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The organization's region (setting locale.region) from the admin's browser (owner, 6 Dec 2026:
// "auto detect from the user's browser settings"): while the setting is empty, the first admin who
// may change settings sets it from the browser's languages, once, through the normal settings API
// (audited like any change). Demo mode waits for it to pick its people, companies and helpdesk number.

import { api } from "./api";

/** The region a browser language list points at, among the regions the server offers ("" = none).
 * A tag's own region wins ("en-SG"); otherwise its likely region ("ja" -> JP, "de" -> DE). */
export function regionFromLanguages(languages: readonly string[], offered: readonly string[]): string {
  const ok = (r: string | undefined) => (r && offered.includes(r.toUpperCase()) ? r.toUpperCase() : "");
  for (const tag of languages) {
    const explicit = tag.split(/[-_]/).find((p, i) => i > 0 && /^[A-Za-z]{2}$/.test(p));
    if (ok(explicit)) return ok(explicit);
  }
  for (const tag of languages) {
    try {
      const r = ok(new Intl.Locale(tag).maximize().region);
      if (r) return r;
    } catch {
      // Not a valid tag: skip it.
    }
  }
  return "";
}

/** The browser's languages, most preferred first. */
export function browserLanguages(): string[] {
  const list = navigator.languages?.length ? [...navigator.languages] : [navigator.language];
  return list.filter(Boolean);
}

interface RegionSetting {
  key: string;
  value: unknown;
  source: string;
  version: number;
  can_edit: boolean;
  kind: { options?: { value: string }[] };
}

/** Sets locale.region from this browser when it is still empty and this admin may change it.
 * Returns the region set, or "" when nothing was done. Never throws. */
export async function fillRegionFromBrowser(): Promise<string> {
  try {
    const r = await api.get<{ settings: RegionSetting[] }>("/settings");
    const s = r.settings.find((x) => x.key === "locale.region");
    if (!s || s.value !== "" || s.source === "environment" || !s.can_edit) return "";
    const offered = (s.kind.options ?? []).map((o) => o.value).filter(Boolean);
    const region = regionFromLanguages(browserLanguages(), offered);
    if (!region) return "";
    await api.patch("/settings", { values: { "locale.region": region }, versions: { "locale.region": s.version } });
    return region;
  } catch {
    return "";
  }
}
