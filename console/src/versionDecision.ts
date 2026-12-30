// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which of many ticked app versions an approval or rejection covers, and sending them in batches.

/** Versions still waiting for a decision. */
const OPEN = ["quarantined", "ready", "needs_review"];

/** Ticked versions by what a decision does with them. */
export interface Covered<T> {
  /** The decision covers these. */
  go: T[];
  /** In quarantine or in need of review: an approval covers them only when asked to, with a reason. */
  early: T[];
  /** Staging hasn't converted them yet, so there is no package to approve. */
  unconverted: T[];
  /** Approved, rejected (also by the malware scan) or withdrawn already. */
  decided: T[];
}

/**
 * Split ticked versions into those `decision` covers and those it leaves out. Ticking an app ticks all
 * its packages and a selection can reach beyond the page, so nobody looked at each version: an approval
 * covers what is ready, and never brings back a version that was rejected or withdrawn.
 */
export function coveredBy<T extends { status: string; format?: string }>(decision: "approve" | "reject", rows: readonly T[]): Covered<T> {
  const open = rows.filter((r) => OPEN.includes(r.status));
  const decided = rows.filter((r) => !OPEN.includes(r.status));
  if (decision === "reject") return { go: open, early: [], unconverted: [], decided };
  const converted = open.filter((r) => !!r.format);
  return {
    go: converted.filter((r) => r.status === "ready"),
    early: converted.filter((r) => r.status !== "ready"),
    unconverted: open.filter((r) => !r.format),
    decided,
  };
}

/** `items` in batches of at most `n`, as the server takes them. */
export function batches<T>(items: readonly T[], n: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += n) out.push(items.slice(i, i + n));
  return out;
}
