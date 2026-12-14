// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Which of many ticked app versions an approval or rejection covers, and sending them in batches.

/** Versions still waiting for a decision. */
const OPEN = ["quarantined", "ready", "needs_review"];

/**
 * Split ticked versions into those `decision` covers and those it leaves out, for a selection that
 * reaches beyond the page on screen: nobody looked at each row, so it never brings back a version
 * that was rejected (also by the malware scan) or withdrawn, and one that staging hasn't converted
 * yet doesn't hold up the others.
 */
export function coveredBy<T extends { status: string; format?: string }>(decision: "approve" | "reject", rows: readonly T[]): { go: T[]; left: T[] } {
  const go = rows.filter((r) => OPEN.includes(r.status) && (decision === "reject" || !!r.format));
  return { go, left: rows.filter((r) => !go.includes(r)) };
}

/** `items` in batches of at most `n`, as the server takes them. */
export function batches<T>(items: readonly T[], n: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += n) out.push(items.slice(i, i + n));
  return out;
}
