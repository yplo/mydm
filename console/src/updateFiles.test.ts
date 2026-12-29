// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { fileState, type UpdateFile } from "./updateFiles";

const file: UpdateFile = { digest: "x", name: "a.msu", update_id: "u", status: "waiting" };
const on = { enabled: true, full: false };

describe("files of approved Windows updates", () => {
  it("says why a file isn't there yet", () => {
    expect(fileState(file, on)).toBe("Waiting");
    expect(fileState(file, { ...on, full: true })).toBe("Waiting for room");
    // Nothing waits while the download is off.
    expect(fileState(file, { enabled: false, full: true })).toBe("Missing");
  });

  it("shows how far a download is", () => {
    const f = { ...file, status: "downloading" };
    expect(fileState(f, on)).toBe("Downloading");
    expect(fileState({ ...f, progress_done: 2048 }, on)).toBe("Downloading 2 KB");
    expect(fileState({ ...f, progress_done: 350 * 1024 * 1024, progress_total: 700 * 1024 * 1024 }, on)).toBe("Downloading: 350.0 MB of 700.0 MB");
  });

  it("gives the reason of a failure and when it is tried again", () => {
    const now = new Date("2026-12-25T10:00:00Z");
    const f = { ...file, status: "failed", last_error: "no file", next_try_at: "2026-12-25T11:00:00Z" };
    expect(fileState(f, on, now)).toContain("Next try");
    expect(fileState({ ...f, next_try_at: null }, on, now)).toBe("Failed: no file");
    expect(fileState(f, { ...on, enabled: false }, now)).toBe("Failed: no file");
  });
});
