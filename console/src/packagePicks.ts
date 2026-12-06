// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Packages picked in the package browser, across feeds (PLAN.md, "Upstream updates", package browser).

export interface Pick {
  feed_id: string;
  feed_name: string;
  package_id: string;
  name: string;
}

/** Package IDs are case-insensitive on every feed kind. */
export function pickKey(p: { feed_id: string; package_id: string }): string {
  return `${p.feed_id}:${p.package_id.toLowerCase()}`;
}

/** Add (`on`) or remove a package. Picks keep their order and never appear twice. */
export function togglePick(picks: Pick[], p: Pick, on: boolean): Pick[] {
  const k = pickKey(p);
  if (!on) return picks.filter((x) => pickKey(x) !== k);
  return picks.some((x) => pickKey(x) === k) ? picks : [...picks, p];
}
