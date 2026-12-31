// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { releaseFromFile } from "./frameworks";

describe("the release of a baseline zip", () => {
  it("comes from Microsoft's file names", () => {
    expect(releaseFromFile("Windows 11 v25H2 Security Baseline.zip")).toBe("Windows 11 v25H2");
    expect(releaseFromFile("Windows Server 2025 Security Baseline - 2506.zip")).toBe("Windows Server 2025 - 2506");
    expect(releaseFromFile("Microsoft Edge v139 Security Baseline.zip")).toBe("Edge v139");
    expect(releaseFromFile("Windows-11-v24H2-Security-Baseline_FINAL.ZIP")).toBe("Windows 11 v24H2");
  });

  it("is empty when the name says nothing", () => {
    expect(releaseFromFile("Security Baseline.zip")).toBe("");
  });
});
