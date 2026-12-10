// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { compareVersions, flavourPlatform, olderDevices, packageRows, signCommand, usableReleases, versionToSign } from "./agentPackages";
import { parseReleaseKey } from "./pages";
import type { Overview, SourcePackage } from "./updatesPage";

const pkg = (version: string, flavour: string, state = "available"): SourcePackage => ({ sha256: `${flavour}-${version}`, version, flavour, size: 1, state });
const rel = (version: string, more = {}) => ({ version, expired: false, halted_at: null, ...more }) as Overview["releases"][number];

describe("agent packages", () => {
  it("lists packages nobody has downloaded yet, as on a new server", () => {
    const rows = packageRows([], [pkg("26.12.2", "msi-x86_64"), pkg("26.12.2", "deb-x86_64", "wanted")]);
    expect(rows.map((r) => [r.platform, r.flavour, r.state])).toEqual([
      ["linux", "deb-x86_64", "wanted"],
      ["windows", "msi-x86_64", "available"],
    ]);
  });
  it("shows a downloaded package once, newest version first", () => {
    const stored = [{ platform: "linux", flavour: "deb-x86_64", version: "26.12.2", sha256: "deb-x86_64-26.12.2", is_current: true }];
    const rows = packageRows(stored, [pkg("26.12.2", "deb-x86_64", "cached"), pkg("26.12.10", "deb-x86_64")]);
    expect(rows.map((r) => [r.version, r.state, r.current])).toEqual([
      ["26.12.10", "available", false],
      ["26.12.2", "cached", true],
    ]);
  });
  it("knows platforms and version order", () => {
    expect([flavourPlatform("msi-win7_x86_64"), flavourPlatform("pkg-x86_64"), flavourPlatform("rpm-desktop-i686")]).toEqual(["windows", "freebsd", "linux"]);
    expect(compareVersions("26.12.10", "26.12.2")).toBeGreaterThan(0);
    expect(compareVersions("0.2", "0.2.0")).toBe(0);
  });
  it("offers only releases that can be sent and counts devices behind", () => {
    expect(usableReleases({ releases: [rel("26.12.2"), rel("26.12.10"), rel("27.1.1", { expired: true }), rel("27.1.2", { halted_at: "x" })] })).toEqual(["26.12.10", "26.12.2"]);
    const versions = [
      { platform: "linux", agent_version: "0.1.0", devices: 5 },
      { platform: "windows", agent_version: "26.12.6", devices: 4 },
      { platform: "windows", agent_version: null, devices: 1 },
    ];
    expect(olderDevices({ versions }, "26.12.2")).toBe(6);
  });
  it("names the version still to sign", () => {
    expect(versionToSign({ releases: [], packages: [pkg("26.12.2", "deb-x86_64")] })).toBe("26.12.2");
    expect(versionToSign({ releases: [rel("26.12.2")], packages: [pkg("26.12.2", "deb-x86_64")] })).toBeNull();
    expect(versionToSign({ releases: [], packages: [] })).toBeNull();
    expect(signCommand("26.12.2", "t-1")).toContain("--tenant t-1 --version 26.12.2 --from-index agent-index.json");
  });
  it("takes only the public half of a release key", () => {
    expect(parseReleaseKey('{"kid":"release-1-a","role":"release","algorithm":"ed25519","public_key":"p"}')).toEqual({ kid: "release-1-a", algorithm: "ed25519", public_key: "p" });
    expect(parseReleaseKey('{"kid":"release-1-a","public_key":"p","seed":"s"}')).toHaveProperty("error");
    expect(parseReleaseKey("release-1")).toHaveProperty("error");
  });
});
