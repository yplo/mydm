// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// When the Settings page warns about backups (backupsPanel.tsx).

import { describe, expect, it } from "vitest";
import { backupWarning, type BackupRun } from "./backupsPanel";

const now = Date.parse("2026-12-05T10:00:00Z");
const run = (status: string, hoursAgo: number, detail?: BackupRun["detail"]): BackupRun => ({
  backup_id: "x",
  actor: "system",
  status,
  started_at: new Date(now - hoursAgo * 3600_000).toISOString(),
  finished_at: new Date(now - hoursAgo * 3600_000).toISOString(),
  detail,
});

describe("backupWarning", () => {
  it("warns when backups are off", () => {
    expect(backupWarning({ configured: false, items: [] }, now)).toMatch(/MDM_BACKUP_RECIPIENTS/);
  });
  it("is quiet after a recent good backup, even with a skipped one after it", () => {
    expect(backupWarning({ configured: true, items: [run("skipped", 1), run("done", 8)] }, now)).toBeNull();
  });
  it("warns about a failed or unrestorable last backup", () => {
    expect(backupWarning({ configured: true, items: [run("failed", 1, { error: "disk full" }), run("done", 25)] }, now)).toMatch(/disk full/);
    expect(backupWarning({ configured: true, items: [run("unverified", 1, { verify_error: "tables missing" })] }, now)).toMatch(/tables missing/);
  });
  it("warns when nothing has been backed up, or the last good one is old", () => {
    expect(backupWarning({ configured: true, items: [] }, now)).not.toBeNull();
    expect(backupWarning({ configured: true, items: [run("done", 48)] }, now)).toMatch(/36/);
  });
});
