// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The same app from several platforms and feeds as one entry (docs/design/app-lifecycle-and-internal-app-store.md,
// "One app, several platforms"): grouping the catalog's rows and choosing packages to track together.

/** The group of an app, as the server gives it; an older server sends none. */
export interface Family {
  key: string;
  name: string;
  custom: boolean;
}

/** The order the console lists platforms in. */
const ORDER = ["windows", "linux", "android", "freebsd"];
const at = (p: string) => (ORDER.includes(p) ? ORDER.indexOf(p) : ORDER.length);

export interface Group<A> {
  key: string;
  name: string;
  members: A[];
}

/** One group per app, in the order their first members come. An app without a family stands alone. */
export function groupApps<A extends { id: string; name: string; platform?: string; family?: Family | null }>(apps: A[]): Group<A>[] {
  const groups = new Map<string, Group<A>>();
  for (const a of apps) {
    const key = a.family?.key ?? a.id;
    const g = groups.get(key);
    if (g) g.members.push(a);
    else groups.set(key, { key, name: a.family?.name ?? a.name, members: [a] });
  }
  for (const g of groups.values()) {
    // Alone, an app goes by its own name.
    if (g.members.length === 1) g.name = g.members[0].name;
    g.members.sort((a, b) => at(a.platform ?? "") - at(b.platform ?? ""));
  }
  return [...groups.values()];
}

/** A package that is the same app (`GET /api/v1/app-updates/matches`). */
export interface PackageMatch {
  feed_id: string;
  feed_name: string;
  feed_kind: string;
  platform: string;
  package_id: string;
  name: string;
  version?: string | null;
  publisher?: string | null;
  match: "asked" | "known" | "name";
  source_id?: string | null;
  app_id?: string | null;
  blocked?: string | null;
}

/** Can still be tracked. */
export function open(m: PackageMatch): boolean {
  return !m.source_id && !m.blocked;
}

/**
 * What "All platforms" ticks: the package asked about and the sure matches. Linux feeds are each for
 * their own distribution, so one package of each (Alpine has firefox and firefox-esr); Windows and
 * Android need one, and none where one is tracked.
 * Packages that only share the name are left to the admin.
 */
export function allPlatforms(list: PackageMatch[]): PackageMatch[] {
  const sure = list.filter((m) => m.match !== "name");
  const out: PackageMatch[] = [];
  for (const m of sure) {
    if (!open(m)) continue;
    const same = sure.filter((x) => x.platform === m.platform && (m.platform !== "linux" || x.feed_id === m.feed_id));
    const best = same.filter(open).find((x) => x.feed_kind.startsWith("winget")) ?? same.find(open);
    if (m.match !== "asked" && (best !== m || same.some((x) => x.source_id || x.match === "asked"))) continue;
    out.push(m);
  }
  return out;
}

/** Matches by platform, in the order the console lists platforms. */
export function byPlatform(list: PackageMatch[]): [string, PackageMatch[]][] {
  return [...new Set(list.map((m) => m.platform))].sort((a, b) => at(a) - at(b)).map((p) => [p, list.filter((m) => m.platform === p)]);
}
