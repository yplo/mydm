// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The list of versions by app (`GET /api/v1/app-updates/versions?by=app`): the packages one app has in
// several feeds as one row, and what that row says about them. The server decides which belong together,
// as it does for the catalog (`appFamilies.ts`).
import { groupApps, type Group } from "./appFamilies";

/** What the server says about a version's place among its app's packages. */
export interface VersionGroup {
  key: string;
  name: string;
  platform: string;
  /** A newer version of the same package for the same devices, approved or ready for approval. */
  newer?: { source_id: string; feed_name: string; version: string };
  /** Whether a device reports the distribution release its feed is for; absent when it isn't for one. */
  release_in_use?: boolean;
}

interface Row {
  source_id: string;
  version: string;
  name: string;
  status: string;
  group?: VersionGroup;
}

/** One group per app, in the list's order; a version keeps its place within its app. */
export function versionGroups<R extends Row>(rows: readonly R[]): Group<R>[] {
  const all = groupApps(rows.map((row) => ({ id: row.source_id, name: row.name, family: row.group && { key: row.group.key, name: row.group.name, custom: false }, row })));
  return all.map((g) => ({ key: g.key, name: g.name, members: g.members.map((m) => m.row) }));
}

/** The order an app's row names states in: what waits for a person first. */
const STATES = ["ready", "needs_review", "quarantined", "approved", "rejected", "withdrawn"];

/** How many versions are in each state. */
export function stateCounts(rows: readonly { status: string }[]): [string, number][] {
  const n = new Map<string, number>();
  for (const r of rows) n.set(r.status, (n.get(r.status) ?? 0) + 1);
  const at = (s: string) => (STATES.includes(s) ? STATES.indexOf(s) : STATES.length);
  return [...n].sort((a, b) => at(a[0]) - at(b[0]));
}

/** A version without what a distribution adds to it: "1:0.78-2+deb12u1" is 0.78. Other platforms' versions stay as they are. */
export function upstreamVersion(version: string, platform?: string): string {
  if (platform !== "linux" && platform !== "freebsd") return version;
  const plain = version.replace(/^\d+:/, "").replace(/-[^-]*$/, "");
  return plain.replace(/[+~](dfsg|ds|deb|ubuntu|git).*$/i, "").replace(/[_,]\d+$/, "") || version;
}

/** The different upstream versions of an app's packages, newest first. */
export function upstreamVersions(rows: readonly { version: string; group?: VersionGroup }[]): string[] {
  // "0.84.0.0" on Windows is the 0.84 of the others: the shortest way to write it stands for all.
  const short = new Map<string, string>();
  for (const v of rows.map((r) => upstreamVersion(r.version, r.group?.platform))) {
    const same = v.replace(/(\.0+)+$/, "");
    const known = short.get(same);
    if (!known || v.length < known.length) short.set(same, v);
  }
  const all = [...short.values()];
  return all.sort((a, b) => b.localeCompare(a, "en", { numeric: true }));
}

/** The different values of a column, in the list's order. */
export const distinct = (values: (string | undefined | null)[]): string[] => [...new Set(values.filter((v): v is string => !!v))];
