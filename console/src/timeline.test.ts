// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { asOfParam, bytes, rowText } from "./timeline";

describe("device timeline", () => {
  it("shows an app update as old → new version", () => {
    const r = rowText({
      at: "2026-12-09T10:00:00Z",
      kind: "apps",
      title_key: "inventory.changed",
      params: { section: "apps", count: 1, changes: [{ item: "chrome", change: "changed", old: { name: "Chrome", version: "130" }, new: { name: "Chrome", version: "131" } }] },
    });
    expect(r.title).toBe("Apps: 1 change");
    expect(r.lines).toEqual(["Chrome: 130 → 131"]);
  });

  it("lists component swaps and says how many more there were", () => {
    const r = rowText({
      at: "2026-12-09T10:00:00Z",
      kind: "hardware",
      title_key: "inventory.changed",
      params: {
        section: "hardware",
        count: 3,
        changes: [
          { item: "disk:A", change: "removed", old: { model: "Samsung 980", capacity: 500e9 } },
          { item: "disk:B", change: "added", new: { model: "WD SN770", capacity: 1e12 } },
        ],
      },
    });
    expect(r.title).toBe("Hardware: 3 changes");
    expect(r.lines).toEqual(["disk:A removed", "disk:B added", "… and 1 more"]);
  });

  it("shows only the disks and the network interfaces that differ", () => {
    const row = (section: string, item: string, old: unknown, now: unknown) =>
      rowText({ at: "2026-12-20T10:00:00Z", kind: section, title_key: "inventory.changed", params: { section, count: 1, changes: [{ item, change: "changed", old, new: now }] } }).lines;
    const c = { mount: "C:\\", fs: "NTFS", total_bytes: 500e9, free_bytes: 9e9 };
    expect(row("hardware", "disks", [c], [{ ...c, free_bytes: 8e9 }, { mount: "D:\\", fs: "NTFS", total_bytes: 1e12 }])).toEqual(["D:\\ (NTFS, 1000 GB) added"]);
    expect(row("hardware", "disks", [c], [{ ...c, total_bytes: 750e9 }])).toEqual(["C:\\: NTFS, 500 GB → NTFS, 750 GB"]);
    const lo = { name: "lo", mac: "00:00:00:00:00:00", addresses: ["127.0.0.1/8", "::1/128"] };
    const wifi = { name: "Wi-Fi", mac: "00:0c:29:b5:bb:f8", addresses: ["fe80::1/64", "10.0.0.5/24", "2001:db8:1:2::9/64"] };
    const eth = { name: "Ethernet", mac: "00:0c:29:b5:bb:f9", addresses: ["192.168.1.5/24"] };
    expect(row("network", "interfaces", [lo, wifi, eth], [{ ...eth, addresses: ["192.168.1.9/24"] }, { ...wifi, addresses: ["2001:db8:1:2:aaaa::1/128", "10.0.0.5/24"] }, lo])).toEqual([
      "Ethernet: 192.168.1.5, 00:0c:29:b5:bb:f9 → 192.168.1.9, 00:0c:29:b5:bb:f9",
    ]);
  });

  it("names the devices of a replacement, never as JSON", () => {
    const r = rowText({
      at: "2026-12-19T10:00:00Z",
      kind: "hardware",
      title_key: "inventory.changed",
      params: {
        section: "hardware",
        count: 1,
        changes: [{ item: "replaced", change: "changed", old: { device_id: "a", hostname: "PC-1", serial: "S1" }, new: { device_id: "b", hostname: "PC-2", serial: null } }],
      },
    });
    expect(r.lines).toEqual(["replaced: PC-1, S1 → PC-2"]);
  });

  it("names management rows after the audit action and its actor", () => {
    const r = rowText({ at: "2026-12-09T10:00:00Z", kind: "management", title_key: "audit.device.enroll", params: {}, actor: "token:abc" });
    expect(r.title).toBe("Device enroll");
    expect(r.lines).toEqual(["by token:abc"]);
  });

  it("formats sizes and the as-of time", () => {
    expect(bytes(17_179_869_184)).toBe("17.2 GB");
    expect(bytes(512e6)).toBe("512 MB");
    expect(asOfParam("")).toBeNull();
    const iso = asOfParam("2026-11-01T12:00")!;
    expect(new Date(iso).getTime() - new Date("2026-11-01T12:00").getTime()).toBe(59_999);
  });
});
