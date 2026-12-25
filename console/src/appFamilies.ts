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
  /** Windows apps of the same name not grouped with it: another maker is named, or none. */
  similar?: Similar[];
}

/** An app that may be the same one; `likely` when the feeds have both in the same version. */
export interface Similar {
  app_id: string;
  name: string;
  likely: boolean;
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
  /** `maker`: same name and maker. `likely`: same name and version, another maker named. */
  match: "asked" | "known" | "maker" | "likely" | "name";
  source_id?: string | null;
  app_id?: string | null;
  blocked?: string | null;
  /** The feed's place in the order of feeds of its platform, from 1; none for Linux and FreeBSD. */
  feed_order?: number | null;
}

/** Can still be tracked. */
export function open(m: PackageMatch): boolean {
  return !m.source_id && !m.blocked;
}

/**
 * The package to track instead of the one asked about: surely the same app, not tracked yet, from a
 * feed that goes before the asked one. None where a feed of that platform already has the app tracked,
 * and none for Linux, whose feeds are each for their own distribution.
 */
export function instead(list: PackageMatch[]): PackageMatch | undefined {
  const asked = list.find((m) => m.match === "asked");
  if (!asked?.feed_order || !open(asked)) return undefined;
  const sure = list.filter((m) => m.platform === asked.platform && (m.match === "known" || m.match === "maker"));
  if (sure.some((m) => m.source_id)) return undefined;
  return first(sure.filter((m) => open(m) && (m.feed_order ?? Infinity) < asked.feed_order!));
}

/**
 * The package to offer for a policy instead of the one clicked: surely the same app from a feed that
 * goes first. Unlike `instead`, a copy that is tracked already counts, and goes before the others: it may
 * have approved versions. A clicked package that is tracked stays the choice.
 */
export function insteadInPolicy(list: PackageMatch[]): PackageMatch | undefined {
  const asked = list.find((m) => m.match === "asked");
  if (!asked?.feed_order || !open(asked)) return undefined;
  const before = list.filter((m) => m.platform === asked.platform && (m.match === "known" || m.match === "maker") && !m.blocked && (m.feed_order ?? Infinity) < asked.feed_order!);
  const tracked = before.filter((m) => m.app_id);
  return first(tracked.length ? tracked : before);
}

/** The one whose feed goes first; the server's own order among equals. */
function first(list: PackageMatch[]): PackageMatch | undefined {
  return [...list].sort((a, b) => (a.feed_order ?? 0) - (b.feed_order ?? 0))[0];
}

/**
 * What "All platforms" ticks: the package asked about, and one package for every other place the app
 * comes from. Linux feeds are each for their own distribution, so one of each feed (Alpine has firefox
 * and firefox-esr); Windows and Android need one, and none where one is tracked. A package known to be
 * the app (or of the same name and maker) goes before a likely one, that before one that only shares
 * the name; among equals the order of feeds decides (winget first unless an admin changed it). A
 * package asked about gives way as `instead` says. Without the
 * name-only ones the choice would do nothing for most apps, since MyDM knows only some by their
 * packages; the dialog marks them, and nothing is tracked before the admin confirms.
 */
export function allPlatforms(list: PackageMatch[]): PackageMatch[] {
  const places = new Map<string, PackageMatch[]>();
  for (const m of list) {
    const place = m.platform === "linux" ? `linux:${m.feed_id}` : m.platform;
    places.set(place, [...(places.get(place) ?? []), m]);
  }
  const picked = new Set<PackageMatch>();
  for (const all of places.values()) {
    const asked = all.find((m) => m.match === "asked");
    if (asked) {
      if (open(asked)) picked.add(instead(list) ?? asked);
      continue;
    }
    const tiers = [all.filter((m) => m.match === "known" || m.match === "maker"), all.filter((m) => m.match === "likely"), all];
    const same = tiers.find((l) => l.length) ?? all;
    if (same.some((m) => m.source_id)) continue;
    const best = first(same.filter(open));
    if (best) picked.add(best);
  }
  return list.filter((m) => picked.has(m));
}

/** Matches by platform, in the order the console lists platforms. */
export function byPlatform(list: PackageMatch[]): [string, PackageMatch[]][] {
  return [...new Set(list.map((m) => m.platform))].sort((a, b) => at(a) - at(b)).map((p) => [p, list.filter((m) => m.platform === p)]);
}
