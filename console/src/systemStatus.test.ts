// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { isServerDown } from "./systemStatus";

describe("server status", () => {
  it("treats only the supervisor's 503 codes as the server being down", () => {
    expect(isServerDown(503, "starting")).toBe(true);
    expect(isServerDown(503, "unavailable")).toBe(true);
    expect(isServerDown(503, "stopping")).toBe(true);
    expect(isServerDown(503, "vault_locked")).toBe(false);
    expect(isServerDown(500, "starting")).toBe(false);
  });
});
