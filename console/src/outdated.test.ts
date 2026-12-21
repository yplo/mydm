// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Tests of outdated.ts: what can be ticked, what "Update all" leaves out, and the counts shown.
import { expect, test } from "vitest";
import { movable, reach, rowKey, selectable, type OutdatedApp } from "./outdated";

const row = (source_id: string, group_id: string, held?: string): OutdatedApp => ({
  source_id, group_id, held, app_id: source_id, name: source_id, feed_name: "feed", group_name: group_id, policy_id: "p", current_version: "1.0", newest_version: "1.1", rollout: "manual",
});

test("update all leaves pinned and paused apps; a paused one can be ticked, a pinned one can't", () => {
  const rows = [row("a", "g1"), row("a", "g2"), row("b", "g1", "pinned"), row("c", "g1", "paused"), row("d", "g1", "something new")];
  expect(movable(rows).map(rowKey)).toEqual(["a g1", "a g2"]);
  expect(rows.filter(selectable).map(rowKey)).toEqual(["a g1", "a g2", "c g1"]);
});

test("reach counts apps and device groups once", () => {
  expect(reach([row("a", "g1"), row("a", "g2"), row("b", "g1")])).toEqual({ apps: 2, groups: 2 });
  expect(reach([])).toEqual({ apps: 0, groups: 0 });
});
