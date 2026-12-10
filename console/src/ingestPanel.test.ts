// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// When the panel of waiting device reports warns.

import { expect, test } from "vitest";
import { ingestWarning, type IngestState } from "./ingestPanel";

const now = Date.parse("2026-12-07T10:00:00Z");
const state = (over: Partial<IngestState>): IngestState => ({ max_waiting: 50000, waiting: 0, retrying: 0, failed: 0, failed_items: [], ...over });

test("quiet while the queue is empty, young or only waiting for another try", () => {
  expect(ingestWarning(state({}), now)).toBeNull();
  expect(ingestWarning(state({ waiting: 400, oldest: "2026-12-07T09:58:00Z" }), now)).toBeNull();
  expect(ingestWarning(state({ waiting: 1, retrying: 1, oldest: "2026-12-07T09:00:00Z" }), now)).toBeNull();
});

test("warns when the server is behind or the queue is full", () => {
  expect(ingestWarning(state({ waiting: 400, oldest: "2026-12-07T09:40:00Z" }), now)).toContain("behind");
  expect(ingestWarning(state({ max_waiting: 10, waiting: 10, oldest: "2026-12-07T09:59:59Z" }), now)).toContain("full");
  expect(ingestWarning(state({ max_waiting: 0, waiting: 3, oldest: "2026-12-07T09:59:59Z" }), now)).toBeNull();
});
