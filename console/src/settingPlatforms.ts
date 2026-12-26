// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which platforms a setting, and so a policy or template, reaches: the setting's own list wins over
// what its type could run on (docs/design/policy-model.md). Every page that names a policy's platforms
// takes them from here.

import type { JsonSchema, Setting } from "./api";

export type SchemaLookup = (type: string) => JsonSchema | undefined;

export const ALL_PLATFORMS = ["windows", "linux", "android", "freebsd"];

/** Platforms a new setting gets: its schema's, or none (= every platform) for all-platform types.
 * The server fills the same default on publish (`mdm-api` `default_platforms`). */
export function defaultPlatforms(sch?: JsonSchema): string[] | undefined {
  const list = sch?.["x-platforms"] ?? [];
  return list.length && !ALL_PLATFORMS.every((p) => list.includes(p)) ? [...list] : undefined;
}

/** Every platform a type can be ticked for. */
export function possiblePlatforms(sch?: JsonSchema): string[] {
  return sch?.["x-platforms"]?.length ? [...sch["x-platforms"], ...(sch["x-optional-platforms"] ?? [])] : ALL_PLATFORMS;
}

/** The Android settings the server made from a CA certificate setting (`mdm-api` `cert_names.rs`). */
const SHARED_CA = /^shared-ca-(.+)-[0-9a-f]{16}$/;

/** A published version's settings as an admin edits them: the ones the server made for Android are
 * the tick on the setting they were made from, and make one for Android alone where that isn't there. */
export function editable(settings: Setting[]): Setting[] {
  const CA = "desktop.ca_certificates@1";
  const from = (s: Setting) => (s.type === "android.ca_certificate@1" ? SHARED_CA.exec(s.id ?? "")?.[1] : undefined);
  const sources = new Set(settings.filter((s) => s.type === CA).map((s) => s.id ?? "default"));
  const made = new Map<string, Setting[]>();
  for (const s of settings) {
    const id = from(s);
    if (id !== undefined) made.set(id, [...(made.get(id) ?? []), s]);
  }
  if (!made.size) return settings;
  return settings.flatMap((s) => {
    const id = from(s);
    if (id !== undefined) {
      const all = made.get(id) ?? [];
      if (sources.has(id) || all[0] !== s) return [];
      const certificates = all.map((x) => ({ name: "", x509: (x.value as { X509?: string }).X509 ?? "", store: "root", ...((x.value as { mdm?: { trust_anyway?: boolean } }).mdm?.trust_anyway ? { trust_anyway: true } : {}) }));
      return [{ ...s, type: CA, id, value: { certificates } }];
    }
    if (s.type !== CA || !made.has(s.id ?? "default") || s.platforms?.includes("android")) return [s];
    return [{ ...s, platforms: [...(s.platforms?.length ? s.platforms : ["windows", "linux", "freebsd"]), "android"] }];
  });
}

/** Platforms a setting reaches: its own list, else its schema's, else every platform. */
export function settingPlatforms(s: Setting, sch?: JsonSchema): string[] {
  if (s.platforms?.length) return s.platforms;
  return sch?.["x-platforms"]?.length ? sch["x-platforms"] : ALL_PLATFORMS;
}

/** Platforms a list of settings reaches: what any of them is sent to. */
export function platformsOf(settings: Setting[], schemaFor: SchemaLookup): string[] {
  return [...new Set(settings.flatMap((s) => settingPlatforms(s, schemaFor(s.type))))].sort();
}

/** Platforms an imported compliance profile is for: those its rules name, or undefined (the type's
 * default) when a rule names none. */
export function rulePlatforms(rules: { platforms?: string[] }[]): string[] | undefined {
  if (!rules.length || rules.some((r) => !r.platforms?.length)) return undefined;
  return [...new Set(rules.flatMap((r) => r.platforms ?? []))].sort();
}

/** The platforms a policy looks written for, when some of its settings are sent to others as well:
 * those every setting shares, with a compliance profile made from a bundled template counted as the
 * template's. Null when nothing goes further, or when the settings share no platform (a policy for
 * several platforms on purpose). Policies published before templates named their platforms need it. */
export function narrowerPlatforms(settings: Setting[], schemaFor: SchemaLookup, templates: { id: string; platforms?: string[] }[]): string[] | null {
  if (!settings.length) return null;
  const meant = settings.map((s) => {
    const on = settingPlatforms(s, schemaFor(s.type));
    const profile = (s.value as { profile?: { id?: string } } | null)?.profile?.id;
    const tpl = s.type === "desktop.compliance_profile@1" ? templates.find((x) => x.id === profile)?.platforms : undefined;
    return tpl ? on.filter((p) => tpl.includes(p)) : on;
  });
  const shared = meant[0].filter((p) => meant.every((m) => m.includes(p))).sort();
  return shared.length && shared.length < platformsOf(settings, schemaFor).length ? shared : null;
}
