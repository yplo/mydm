// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Words and search of the app provenance chain.
import { describe, expect, it } from "vitest";
import { factLabel, factValue, installedBy, matchesSearch, pathDifferences, pathMissing, programName, signerText, type AppPath, type Chain } from "./provenance";

const chain: Chain = {
  device_id: "d",
  traced: true,
  policy: { id: "p", name: "Office apps", version: 3, published_by: "a", published_at: "2026-12-07T00:00:00Z", deleted: false },
  trace: { app_key: "win:{A}", name: "7-Zip", channel: "mdm", programs: [{ path: "C:\\Program Files\\7-Zip\\7zFM.exe", sha256: "abc123" }] },
};

const path = (x: Partial<AppPath>): AppPath => ({ ...chain, key: "0", devices: 2, most_common: false, missing: [], differs: [], ...x });

describe("app provenance", () => {
  it("says in what a path differs", () => {
    const differs = [{ kind: "policy_version" }, { kind: "a_newer_kind" }, { kind: "programs", programs_total: 4, programs: [{ path: "C:\\7z.exe", change: "changed" }, { path: "/usr/bin/x", change: "missing" }] }];
    expect(pathDifferences(path({ differs }))).toEqual(["Policy version 3", "7z.exe has another hash", "x is missing", "2 more programs differ"]);
    expect(pathDifferences(path({ differs: [{ kind: "feed" }, { kind: "updated" }] }))).toEqual(["Uploaded or added by hand", "Not updated outside MyDM"]);
  });
  it("says which steps nobody reported", () => {
    expect(pathMissing(path({}))).toBe("");
    expect(pathMissing(path({ missing: ["policy", "programs", "a_newer_step"] }))).toBe("Not known: Policy, Programs");
    expect(pathMissing(path({ traced: false, missing: ["feed"] }))).toContain("doesn't report");
  });
  it("puts compared values in words", () => {
    expect(factValue("channel", "mdm")).toBe("MyDM");
    expect(factValue("app_signer", "by igor pavlov")).toBe("Signed by igor pavlov");
    expect(factValue("installer_signer", "unsigned")).toBe("Not signed");
    expect(factValue("change", "added service helper")).toBe("added service helper");
    expect(factLabel("a_newer_kind")).toBe("a_newer_kind");
  });
  it("names programs from either kind of path", () => {
    expect(programName("C:\\Program Files\\7-Zip\\7zFM.exe")).toBe("7zFM.exe");
    expect(programName("/usr/bin/htop")).toBe("htop");
  });
  it("searches app, policy, program and hash", () => {
    for (const q of ["", "7-zip", "office", "7zfm", "ABC123"]) expect(matchesSearch(chain, q)).toBe(true);
    expect(matchesSearch(chain, "firefox")).toBe(false);
  });
  it("tells unsigned from not reported", () => {
    expect(signerText("unsigned")).toBe("Not signed");
    expect(signerText({ by: "Igor Pavlov" })).toBe("Signed by Igor Pavlov");
    expect(signerText(undefined)).toBe("");
  });
  it("reads a newer channel as not known", () => {
    expect(installedBy("carrier_pigeon")).toBe("Not known");
  });
});
