// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A policy on every device group (docs/design/policies-on-every-device-group.md): the types of
// `/policies/{id}/all-groups` and what the form on the policy's page sends.

/** `GET /policies/{id}/all-groups`; the policy fields are absent while it isn't on every group. */
export interface AllGroupsState {
  enabled: boolean;
  /** The version a new group gets. */
  version?: number;
  priority?: number;
  exceptions: { id: string; name: string; version: number | null }[];
}

/** A group's `all_groups` list in `GET /device-groups/{id}/policies` (absent without any). */
export interface OnEveryGroup {
  policy_id: string;
  policy_name: string;
  priority: number;
  excepted: boolean;
}

export interface AllGroupsForm {
  /** Empty: every group keeps the version it has. */
  version: string;
  priority: string;
  exceptions: string[];
}

export function formOf(s: AllGroupsState): AllGroupsForm {
  return { version: "", priority: String(s.priority ?? 10), exceptions: s.exceptions.map((e) => e.id) };
}

/** What `PUT` gets: only what changed, so nothing moves by accident. `null`: nothing to save. */
export function changesOf(s: AllGroupsState, f: AllGroupsForm): Record<string, unknown> | null {
  const body: Record<string, unknown> = {};
  if (f.version) body.version = Number(f.version);
  if (f.priority.trim() !== "" && Number(f.priority) !== s.priority) body.priority = Number(f.priority);
  const had = s.exceptions.map((e) => e.id).sort();
  const now = [...f.exceptions].sort();
  if (had.join() !== now.join()) body.exceptions = now;
  return Object.keys(body).length ? body : null;
}

/** The policies a group has because they are on every group: its own page can't change them. */
export function lockedPolicies(list: OnEveryGroup[] | undefined): Set<string> {
  return new Set((list ?? []).filter((p) => !p.excepted).map((p) => p.policy_id));
}

/** The entry "Every device group" in the list of device groups; no group's id. */
export const EVERY_GROUP = "*";

/** Why a policy can't go to user groups, as the server decides it (`user_groups.rs` `check`), so the
 * card says it before anybody picks a group. `null`: it can. */
export type UserGroupBlock = { why: "default" } | { why: "every" } | { why: "device-groups"; names: string[] } | { why: "settings"; types: string[] };

export function userGroupBlock(p: { defaultPolicy: boolean; onEvery: boolean; deviceGroups: string[]; settingTypes: string[]; deviceOnly: (type: string) => boolean }): UserGroupBlock | null {
  if (p.defaultPolicy) return { why: "default" };
  const types = [...new Set(p.settingTypes)].filter(p.deviceOnly).sort();
  if (types.length) return { why: "settings", types };
  if (p.onEvery) return { why: "every" };
  return p.deviceGroups.length ? { why: "device-groups", names: p.deviceGroups } : null;
}
