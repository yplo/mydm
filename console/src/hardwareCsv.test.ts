// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Reading a hardware list for network installs (hardwareCsv.ts).

import { describe, expect, it } from "vitest";
import { macAddress, machinesFromCsv } from "./hardwareCsv";

const profiles = [
  { id: "p1", name: "Office PCs" },
  { id: "p2", name: "Lab" },
  { id: "p3", name: "lab" },
];

describe("machinesFromCsv", () => {
  it("reads machines by their header row, profiles by name", () => {
    const rows = machinesFromCsv("Service Tag;MAC address;Boot profile;Host name\nABC123;00-11-22-AA-BB-CC | 0011.22aa.bbcd;office pcs;pc-1\n;001122aabbce;;\n", profiles, "p2");
    expect(rows).toEqual([
      { machine: { serial: "ABC123", macs: ["00:11:22:aa:bb:cc", "00:11:22:aa:bb:cd"], profile_id: "p1", hostname: "pc-1" } },
      { machine: { macs: ["00:11:22:aa:bb:ce"], profile_id: "p2" } },
    ]);
  });
  it("never puts the fallback in place of a profile it can't tell", () => {
    const rows = machinesFromCsv("serial,profile\nA1,Offices\nA2,Lab\nA3,p2\n", profiles, "p1");
    expect(rows.map((r) => [r.machine.profile_id, r.unknownProfile])).toEqual([
      [undefined, "Offices"],
      [undefined, "Lab"],
      ["p2", undefined],
    ]);
  });
  it("needs a column that says what a machine is known by", () => {
    expect(() => machinesFromCsv("hostname,profile\npc-1,Lab\n", profiles, "")).toThrow();
    expect(machinesFromCsv("", profiles, "")).toEqual([]);
  });
});

describe("macAddress", () => {
  it("leaves what isn't one for the server to refuse", () => {
    expect(macAddress(" 00:11:22:33:44 ")).toBe("00:11:22:33:44");
  });
});
