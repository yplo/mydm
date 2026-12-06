// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { needsRescan, scanLine, type ScanResult } from "./appUpdates";

const r = (over: Partial<ScanResult>): ScanResult => ({ scanner: "clamav", verdict: "clean", names: [], scanned_at: "2026-12-03T00:00:00Z", ...over });

describe("malware scan lines", () => {
  it("names the scanner, the verdict and what was found", () => {
    expect(scanLine(r({}))).toBe("ClamAV: clean");
    expect(scanLine(r({ verdict: "detected", names: ["Win.Test.EICAR"] }))).toBe("ClamAV: detected: Win.Test.EICAR");
    expect(scanLine(r({ scanner: "virustotal", verdict: "detected", names: ["A: Trojan"], detections: 5, engines: 60 }))).toBe("VirusTotal: detected: A: Trojan (5/60)");
    expect(scanLine(r({ scanner: "virustotal", verdict: "unknown" }))).toBe("VirusTotal: not known to the scanner");
    expect(scanLine(r({ verdict: "error" }))).toBe("ClamAV: scan failed");
  });

  it("selects versions scanned with older signatures, never scanned, or with an old VirusTotal answer", () => {
    const now = Date.parse("2026-12-03T12:00:00Z");
    const row = (version: string, scans?: ScanResult[], format = "msi") => ({ source_id: "s", version, format, scans });
    const rows = [
      row("1", [r({ signature_version: "27500" })]),
      row("2", [r({ signature_version: "27499" })]),
      row("3"),
      row("4", undefined, ""),
      row("5", [r({ signature_version: "27500" }), r({ scanner: "virustotal", scanned_at: "2026-12-01T00:00:00Z" })]),
      row("6", [r({ signature_version: "27500" }), r({ scanner: "virustotal", scanned_at: "2026-12-03T10:00:00Z" })]),
    ];
    expect(needsRescan(rows, now)).toEqual(["s 2", "s 3", "s 5"]);
  });
});
