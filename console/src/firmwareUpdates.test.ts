// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { expect, test } from "vitest";
import { firmwareState, newerVersions, type FirmwareRow } from "./firmwareUpdates";

const row = (version: string, released_at: string, over: Partial<FirmwareRow> = {}, component_id = "dock"): FirmwareRow => ({
  release: { release_id: `${component_id}:${version}`, component_id, name: "Dock", version, released_at, issues: [], size: 1, source: "lvfs", listed: true },
  devices_needing: 0,
  devices_with_part: 1,
  approvals: [],
  ...over,
});

test("going back offers the newer versions of the same part", () => {
  const rows = [row("1.2.4", "2024-01-01"), row("1.2.3", "2023-01-01"), row("9.0.0", "2025-01-01", {}, "mouse")];
  expect(newerVersions(rows, rows[1])).toEqual(["1.2.4"]);
  expect(newerVersions(rows, rows[0])).toEqual([]);
});

test("approved firmware waits until its file is kept", () => {
  const r = row("1.2.4", "2024-01-01");
  expect(firmwareState(r).value).toBe("pending");
  r.approvals = [{ id: "a", action: "install" }];
  expect(firmwareState(r).value).toBe("pending");
  r.release.fetch_error = "no";
  expect(firmwareState(r).value).toBe("failed");
  r.release.file_sha256 = "ab";
  expect(firmwareState(r).value).toBe("approved");
});
