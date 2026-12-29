// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The effective policy of a device or group: what GET /devices/{id}/effective-policy and
// /device-groups/{id}/effective-policy return, and pure helpers for the Effective policy tab
// (docs/design/policy-model.md, "Effective policy"). The page is effectivePolicyView.tsx.

import { t } from "./i18n";
import { canonical, flatten } from "./policyMerge";
import { fieldSchema, type SchemaLookup } from "./settingsExport";
import type { Cell, Sheet } from "./sheet";

/** The policy version a setting comes from. */
export interface EffSource {
  policy_id: string;
  name?: string | null;
  version: number;
  priority: number;
  latest_version?: number | null;
  /** The group's Settings policy (kept by the Settings page). */
  managed?: boolean;
  /** The user group of the device's user it comes through; missing for the device's own group. */
  user_group?: { id: string; name: string };
  deleted?: boolean;
}

export interface EffSetting {
  type: string;
  id: string;
  scope?: string;
  platforms?: string[];
  value: unknown;
  source: EffSource;
}

/** A value that lost the merge, and why. */
export interface EffOverridden extends EffSetting {
  /** lower_priority, tie_broken_by_policy_id, same_policy (unknown values: shown as they are). */
  reason: string;
}

export interface EffRow extends EffSetting {
  overridden: EffOverridden[];
  /** The state in the device's latest report (device view only). */
  reported?: { state: string; detail?: string | null };
}

export interface EffPolicy extends EffSource {
  published_by?: string;
  published_at?: string;
  settings: number;
  kept: number;
  overridden: number;
  other_platforms: number;
}

export interface EffectivePolicy {
  revision: number | null;
  issued_at?: string | null;
  platform: string;
  sha256: string | null;
  policies: EffPolicy[];
  settings: EffRow[];
  other_platforms: Omit<EffSetting, "value">[];
  group_id?: string | null;
  group_name?: string | null;
  /** Device view: the user groups of its user, and whether its agent gets their policies. */
  user_groups?: { id: string; name: string }[];
  user_groups_supported?: boolean;
  /** Device group view: the user groups merged in, as picked from `devices.expected`. */
  with_user_groups?: { id: string; name: string }[];
  /** Group view: active devices per platform. */
  device_counts?: Record<string, number>;
  /** Group view: which merged policy the group's devices of this platform hold. */
  devices?: Holding;
  /** Device view: the hash the device last reported and whether it matches. */
  device?: { id: string; platform: string; merged_policy_sha256?: string | null; in_sync: boolean | null; last_report_at?: string | null };
}

/** Group view: the devices of the platform by the merged policy they last reported. */
export interface Holding {
  in_sync: number;
  not_yet_applied: number;
  not_reported: number;
  /** One entry per reported hash: current ones first, then the most held; no hash last. */
  held: HeldHash[];
  /** The different merged policies these devices should hold (missing from an older server). */
  expected?: ExpectedPolicy[];
}

/** The groups some devices get policies from: their device group and their person's user groups. */
export interface GroupSet {
  device_group: { id: string; name: string } | null;
  user_groups: { id: string; name: string }[];
  count: number;
}

/** A merged policy that some of the devices should hold, and the sets of groups that add up to it. */
export interface ExpectedPolicy {
  sha256: string | null;
  count: number;
  in_sync: number;
  not_yet_applied: number;
  not_reported: number;
  groups: GroupSet[];
}

/** Whether user groups change what some of the devices should hold, or in a user group's view
 * which device groups its policies meet. One set of a device group alone has nothing to explain. */
export function hasSets(h: Holding): boolean {
  return (h.expected ?? []).some((e) => e.groups.some((g) => g.user_groups.length > 0));
}

/** "Office, with user groups Finance, Sales": the groups a set of devices gets policies from. */
export function setLabel(s: GroupSet): string {
  const group = s.device_group?.name ?? t("Devices without a group");
  if (s.user_groups.length === 0) return t("{group} only", { group });
  return t("{group}, with user groups {names}", { group, names: s.user_groups.map((g) => g.name).join(", ") });
}

/** The groups behind a hash that is right for the devices holding it, when there is more than one
 * right hash to tell apart. */
export function heldSets(h: HeldHash, all: Holding): GroupSet[] {
  if (!h.current || (all.expected?.length ?? 0) < 2) return [];
  return all.expected!.find((e) => e.sha256 === h.merged_policy_sha256)?.groups ?? [];
}

/** Where the effective policy of a device, user group or device group is read; `withGroups`: the
 * user groups to merge into a device group's. */
export function effectivePath(of: { deviceId?: string; userGroupId?: string; groupId?: string }, platform: string | null, withGroups: string[] = []): string {
  if (of.deviceId) return `/devices/${of.deviceId}/effective-policy`;
  if (of.userGroupId) return `/user-groups/${of.userGroupId}/effective-policy?platform=${platform ?? "windows"}`;
  const query = [platform ? `platform=${platform}` : "", withGroups.length > 0 ? `user_groups=${withGroups.join(",")}` : ""].filter(Boolean).join("&");
  return `/device-groups/${of.groupId}/effective-policy${query ? `?${query}` : ""}`;
}

export interface HeldHash {
  merged_policy_sha256: string | null;
  current: boolean;
  count: number;
  /** Only with the permission to view devices; at most 50. */
  devices?: { id: string; hostname?: string | null; last_report_at?: string | null }[];
}

/** What a held hash is: the current merged policy, an older one (by its hash's start) or none reported. */
export function heldLabel(h: HeldHash): string {
  if (h.current) return t("Current merged policy");
  if (!h.merged_policy_sha256) return t("Not reported");
  return t("Older merged policy {hash}", { hash: h.merged_policy_sha256.slice(0, 16) });
}

/** "Baseline v3", or the id's start when the policy has no name. */
export function sourceLabel(s: EffSource): string {
  return t("{name} v{version}", { name: s.name ?? s.policy_id.slice(0, 8), version: s.version });
}

export function reasonText(reason: string): string {
  switch (reason) {
    case "lower_priority":
      return t("lower priority");
    case "tie_broken_by_policy_id":
      return t("same priority, lost the tie");
    case "same_policy":
      return t("set twice in the same policy");
    default:
      return reason;
  }
}

/** A field of the kept value next to the overridden one, for the fields that differ. */
export interface FieldChange {
  path: string;
  kept?: string;
  lost?: string;
}

/** Fields (value, platforms, scope) where an overridden setting differs from the kept one. */
export function changedFields(kept: EffSetting, lost: EffSetting): FieldChange[] {
  const fields = (s: EffSetting) => {
    const m = flatten(s.value, "value");
    if (s.platforms?.length) m.set("platforms", [...s.platforms].sort().join(", "));
    if (s.scope && s.scope !== "device") m.set("scope", s.scope);
    if (kept.type !== lost.type) m.set("type", s.type);
    return m;
  };
  const a = fields(kept);
  const b = fields(lost);
  const keys = [...a.keys(), ...[...b.keys()].filter((k) => !a.has(k))];
  return keys.filter((k) => a.get(k) !== b.get(k)).map((k) => ({ path: k, kept: a.get(k), lost: b.get(k) }));
}

/** Whether the overridden value is the same as the kept one (only the source differs). */
export function sameValue(kept: EffSetting, lost: EffSetting): boolean {
  return changedFields(kept, lost).length === 0 && canonical(kept.value) === canonical(lost.value);
}

/** Rows matching the search (setting title or type, id, policy name, field values) and filter. */
export function filterRows(rows: EffRow[], query: string, onlyConflicts: boolean, title: (type: string) => string | undefined = () => undefined): EffRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => {
    if (onlyConflicts && r.overridden.length === 0) return false;
    if (!q) return true;
    const names = [r.source, ...r.overridden.map((o) => o.source)].map((s) => s.name ?? "");
    const hay = [title(r.type) ?? "", r.type, r.id, ...names, ...flatten(r.value).values()].join("\n").toLowerCase();
    return hay.includes(q);
  });
}

/** The effective policy as one sheet: a row per field of each kept setting, with its source and
 * the values it overrode (export for review). */
export function effectiveSheet(name: string, eff: EffectivePolicy, schemaFor: SchemaLookup): Sheet {
  const rows: Cell[][] = [];
  for (const r of eff.settings) {
    const sch = schemaFor(r.type);
    const lostText = r.overridden.map((o) => `${sourceLabel(o.source)} (${t("priority {n}", { n: o.source.priority })}, ${reasonText(o.reason)})`).join("; ");
    const fields = [...flatten(r.value, "value")];
    for (const [path, value] of fields.length ? fields : [["value", ""]]) {
      const fs = fieldSchema(sch, path);
      const lostValues = r.overridden
        .map((o) => {
          const v = flatten(o.value, "value").get(path);
          return v !== undefined && v !== value ? `${sourceLabel(o.source)}: ${v}` : null;
        })
        .filter(Boolean)
        .join("; ");
      rows.push([sch?.title ?? r.type, r.type, r.id, path.replace(/^value\.?/, "") || "value", value, fs?.title ?? "", r.source.name ?? r.source.policy_id, r.source.version, r.source.priority, lostText, lostValues, r.reported?.state ?? ""]);
    }
  }
  return {
    name,
    header: [t("Setting"), t("Setting type"), t("Setting ID"), t("Field"), t("Value"), t("Description"), t("Policy"), t("Version"), t("Priority"), t("Overrides"), t("Overridden values"), t("State")],
    rows,
  };
}
/** One version of a policy in a setting's history (`GET /policies/{id}/setting-history`). */
export interface HistoryVersion {
  version: number;
  published_by?: string;
  published_at?: string;
  /** The setting in that version; null when the version doesn't have it. */
  setting: { type: string; platforms?: string[]; scope?: string; value: unknown } | null;
}

export interface SettingHistory {
  policy_id: string;
  name?: string;
  latest_version?: number | null;
  type: string;
  id: string;
  scope?: string;
  /** Newest first. */
  versions: HistoryVersion[];
}

/** A field's value in each version (same order as the versions), and whether it changed from
 * the next older version. The row `""` says whether the version has the setting at all. */
export interface HistoryRow {
  path: string;
  values: (string | undefined)[];
  changed: boolean[];
}

function versionFields(v: HistoryVersion): Map<string, string> {
  const out = new Map<string, string>();
  if (!v.setting) return out;
  out.set("", t("set"));
  out.set("type", v.setting.type);
  for (const [k, val] of flatten(v.setting.value, "value")) out.set(k, val);
  if (v.setting.platforms?.length) out.set("platforms", [...v.setting.platforms].sort().join(", "));
  if (v.setting.scope && v.setting.scope !== "device") out.set("scope", v.setting.scope);
  return out;
}

/** Field-by-field history over the given versions (newest first): one row per field any of
 * them has, in first-seen order, with the presence row first. */
export function fieldHistory(versions: HistoryVersion[]): HistoryRow[] {
  const maps = versions.map(versionFields);
  const paths: string[] = [""];
  for (const m of maps) for (const k of m.keys()) if (!paths.includes(k)) paths.push(k);
  return paths.map((path) => {
    const values = maps.map((m) => (path === "" ? m.get("") ?? t("not set") : m.get(path)));
    const changed = values.map((v, i) => i < values.length - 1 && v !== values[i + 1]);
    return { path, values, changed };
  });
}

/** Versions to show folded: the one in effect and the one before it (newest first). Versions
 * newer than the one in effect are left out until the admin asks for the full history. */
export function foldedVersions(versions: HistoryVersion[], current: number): HistoryVersion[] {
  const i = versions.findIndex((v) => v.version === current);
  if (i < 0) return versions.slice(0, 2);
  return versions.slice(i, i + 2);
}

/** Rows to show: every field that has a value in one of the versions shown. In the folded view
 * the presence and type rows only show when they differ. */
export function visibleRows(rows: HistoryRow[], onlyChanged: boolean): HistoryRow[] {
  return rows.filter((r) => {
    if (r.values.every((v) => v === undefined)) return false;
    if ((r.path === "" || r.path === "type") && !r.changed.some(Boolean)) return false;
    return !onlyChanged || r.changed.some(Boolean);
  });
}