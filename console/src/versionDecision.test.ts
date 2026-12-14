// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of versionDecision.ts: what a bulk approval leaves out, and the batches.
import { expect, test } from "vitest";
import { batches, coveredBy } from "./versionDecision";

const v = (status: string, format?: string) => ({ status, format });

test("a bulk approval never brings back rejected or withdrawn versions, nor waits for unconverted ones", () => {
  const rows = [v("ready", "msi"), v("ready"), v("quarantined", "exe"), v("needs_review", "exe"), v("rejected", "msi"), v("withdrawn", "msi"), v("approved", "msi")];
  const a = coveredBy("approve", rows);
  expect(a.go).toEqual([rows[0], rows[2], rows[3]]);
  expect(a.left).toHaveLength(4);
  expect(coveredBy("reject", rows).go).toEqual(rows.slice(0, 4));
});

test("batches", () => {
  expect(batches([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
  expect(batches([], 2)).toEqual([]);
});
