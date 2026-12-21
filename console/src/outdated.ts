// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Apps that are behind their newest approved version: which rows a person may update, and what an
// update of all of them leaves out (Apps > Updates, outdatedApps.tsx).

export interface OutdatedApp {
  source_id: string;
  app_id: string;
  name: string;
  feed_name: string;
  group_id: string;
  group_name: string;
  policy_id: string;
  current_version?: string;
  newest_version: string;
  rollout: string;
  /** `pinned` or `paused`; a newer server may send another reason, which holds the row too. */
  held?: string;
  held_detail?: string;
}

export const rowKey = (r: OutdatedApp) => `${r.source_id} ${r.group_id}`;

/** A pin is never overridden here; a paused app moves when a person ticks it. */
export const selectable = (r: OutdatedApp) => !r.held || r.held === "paused";

/** What **Update all** moves. */
export const movable = (rows: readonly OutdatedApp[]) => rows.filter((r) => !r.held);

/** How many apps and device groups these rows are about. */
export function reach(rows: readonly OutdatedApp[]): { apps: number; groups: number } {
  return { apps: new Set(rows.map((r) => r.source_id)).size, groups: new Set(rows.map((r) => r.group_id)).size };
}
