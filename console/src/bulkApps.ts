// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The ticked apps of the catalog (docs/design/several-apps-at-once.md): which of an app's packages go
// into a policy, and what an app's row says about its versions. The dialogs are in bulkDialogs.tsx.
import type { CatalogApp } from "./apps";
import type { Entry } from "./appFamilies";
import type { OutdatedApp } from "./outdated";
import type { Picked } from "./selection";

/** An app with the packages of it that are ticked. */
export interface Ticked {
  key: string;
  name: string;
  apps: CatalogApp[];
  /** Every package of it is ticked, as ticking the app does: then one for each platform goes into a policy. */
  whole: boolean;
}

/** The ticked packages by app, in the list's order. */
export function tickedEntries(entries: Entry<CatalogApp>[], picked: Picked<CatalogApp>): Ticked[] {
  return entries
    .map((e) => {
      const apps = e.members.filter((m) => picked.has(m.id));
      return { key: e.key, name: e.name, apps, whole: apps.length === e.members.length };
    })
    .filter((e) => e.apps.length > 0);
}

/** A Helm chart or container image: it changes something that already runs, so it is decided on its own page. */
export const isWorkload = (a: CatalogApp) => ["helm", "oci"].includes(a.sources?.[0]?.feed_kind ?? "");

/** The packages of an app that go into a policy: by platform, the chosen ones and all there are. */
export interface Choice {
  key: string;
  name: string;
  platforms: { platform: string; options: CatalogApp[]; chosen: string[] }[];
}

/** The platforms a policy's apps are for: a new app goes in for the same ones. */
export function policyPlatforms(catalog: readonly CatalogApp[], policy: string): string[] {
  return [...new Set(catalog.filter((a) => a.policies?.some((p) => p.id === policy)).map((a) => a.platform))];
}

/**
 * Which packages to propose for a policy. Of an app ticked as a whole, one for each platform: from a feed
 * the policy's apps come from already, else one with an approved version, else the first. Packages ticked
 * one by one all go in. An app no longer tracked can't.
 */
export function proposed(ticked: readonly Ticked[], catalog: readonly CatalogApp[], policy: string): Choice[] {
  const here = catalog.filter((a) => a.policies?.some((p) => p.id === policy));
  const feeds = new Map<string, number>();
  for (const f of here.flatMap((a) => a.sources ?? [])) feeds.set(f.feed_id, (feeds.get(f.feed_id) ?? 0) + 1);
  const rank = (a: CatalogApp) => {
    const s = a.sources?.[0];
    return (s ? (feeds.get(s.feed_id) ?? 0) : 0) * 2 + (!s || s.approved_version ? 1 : 0);
  };
  return ticked
    .map((e) => {
      const free = e.apps.filter((a) => !a.untracked_at && !isWorkload(a));
      return {
        key: e.key,
        name: e.name,
        platforms: [...new Set(free.map((a) => a.platform))].map((platform) => {
          const options = free.filter((a) => a.platform === platform);
          const best = options.reduce((x, y) => (rank(y) > rank(x) ? y : x));
          return { platform, options, chosen: e.whole ? [best.id] : options.map((a) => a.id) };
        }),
      };
    })
    .filter((c) => c.platforms.length > 0);
}

/** The packages a list of choices sends, for these platforms only. */
export function chosenApps(choices: readonly Choice[], platforms: readonly string[]): CatalogApp[] {
  return choices.flatMap((c) => c.platforms.filter((p) => platforms.includes(p.platform)).flatMap((p) => p.options.filter((o) => p.chosen.includes(o.id))));
}

/** A version of the list of versions (`GET /api/v1/app-updates/versions`), as the catalog needs it. */
export interface OpenVersion {
  source_id: string;
  version: string;
  status: string;
  ready_at?: string | null;
}

/** What an app's packages wait for, most urgent first. */
export interface VersionNews {
  /** Ready for a person's approval. */
  ready: OpenVersion[];
  review: OpenVersion[];
  /** In quarantine; the one that ends first. */
  quarantined?: OpenVersion;
  /** Device groups on an older version than the newest approved one. */
  behind: OutdatedApp[];
  /** Why the rollout stands still. */
  halted?: string;
}

export function versionNews(apps: readonly CatalogApp[], open: readonly OpenVersion[], outdated: readonly OutdatedApp[]): VersionNews {
  const ids = new Set(apps.flatMap((a) => a.sources ?? []).map((s) => s.id));
  // MyDM only watches container images: their versions have nothing to approve.
  const watched = new Set(apps.flatMap((a) => a.sources ?? []).filter((s) => s.feed_kind === "oci").map((s) => s.id));
  const mine = open.filter((v) => ids.has(v.source_id));
  const of = (status: string) => mine.filter((v) => v.status === status);
  const time = (v: OpenVersion) => (v.ready_at ? Date.parse(v.ready_at) : Infinity);
  return {
    ready: of("ready").filter((v) => !watched.has(v.source_id)),
    review: of("needs_review"),
    quarantined: of("quarantined").sort((a, b) => time(a) - time(b))[0],
    behind: outdated.filter((o) => ids.has(o.source_id)),
    halted: apps.flatMap((a) => a.sources ?? []).find((s) => s.halted_reason)?.halted_reason,
  };
}

/** The whole days until a quarantine ends, at least 0. */
export function daysLeft(readyAt: string | null | undefined, now = Date.now()): number | null {
  if (!readyAt) return null;
  return Math.max(0, Math.ceil((Date.parse(readyAt) - now) / 86_400_000));
}

/** Where a policy's new version is live after it was published: the groups that moved to it, and those that stay on another version. */
export function whereLive<G extends { moves: boolean }>(groups: readonly G[], moved: boolean): { live: G[]; held: G[] } {
  return { live: groups.filter((g) => moved && g.moves), held: groups.filter((g) => !moved || !g.moves) };
}
